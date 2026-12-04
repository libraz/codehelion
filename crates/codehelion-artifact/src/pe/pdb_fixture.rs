//! Hand-built PE image and PDB (MSF 7.0) bytes for exercising the PDB reader.

#![allow(clippy::expect_used)]

/// RSDS GUID shared by the image and its PDB.
pub(super) const GUID: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
];
/// Section RVA of the `.text` section in both the image and the PDB section table.
pub(super) const TEXT_RVA: u32 = 0x1000;
const AGE: u32 = 1;
const PAGE: usize = 4096;
/// Names block of the `/names` stream: file `a.c` at offset 0.
const NAMES: &[u8] = b"a.c\0";

fn size(value: usize) -> u32 {
    u32::try_from(value).expect("fixture size fits in u32")
}

fn u16le(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn u32le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn pad_to(out: &mut Vec<u8>, length: usize) {
    out.resize(length, 0);
}

/// A minimal PE32+ image: one executable `.text` section and a `CodeView` debug entry.
pub(super) fn pe_image() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"MZ");
    pad_to(&mut out, 0x3c);
    u32le(&mut out, 0x40);
    pad_to(&mut out, 0x40);
    out.extend_from_slice(b"PE\0\0");
    // COFF header: AMD64, two sections, no symbols, 240-byte optional header.
    u16le(&mut out, 0x8664);
    u16le(&mut out, 2);
    out.extend_from_slice(&[0; 12]);
    u16le(&mut out, 240);
    u16le(&mut out, 0x22);
    // Optional header (PE32+): entry point, image base, alignments, sizes.
    u16le(&mut out, 0x20b);
    pad_to(&mut out, 0x40 + 24 + 16);
    u32le(&mut out, TEXT_RVA);
    pad_to(&mut out, 0x40 + 24 + 24);
    out.extend_from_slice(&0x1_4000_0000_u64.to_le_bytes());
    u32le(&mut out, 0x1000);
    u32le(&mut out, 0x200);
    pad_to(&mut out, 0x40 + 24 + 56);
    u32le(&mut out, 0x3000);
    u32le(&mut out, 0x200);
    pad_to(&mut out, 0x40 + 24 + 108);
    u32le(&mut out, 16);
    // Data directories: only the debug directory (index 6) is populated.
    pad_to(&mut out, 0x40 + 24 + 112 + 6 * 8);
    u32le(&mut out, 0x2000);
    u32le(&mut out, 28);
    pad_to(&mut out, 0x40 + 24 + 240);
    // Section headers: `.text` (code) and `.rdata` (initialized data).
    for (name, rva, raw, flags) in [
        (b".text\0\0\0", TEXT_RVA, 0x200_u32, 0x6000_0020_u32),
        (b".rdata\0\0", 0x2000, 0x400, 0x4000_0040),
    ] {
        out.extend_from_slice(name);
        u32le(&mut out, 0x200);
        u32le(&mut out, rva);
        u32le(&mut out, 0x200);
        u32le(&mut out, raw);
        out.extend_from_slice(&[0; 12]);
        u32le(&mut out, flags);
    }
    pad_to(&mut out, 0x200);
    out.extend_from_slice(&[0x90, 0x90, 0xc3]);
    pad_to(&mut out, 0x400);
    // Debug directory entry of type CodeView, followed by its RSDS record.
    u32le(&mut out, 0);
    u32le(&mut out, 0);
    u32le(&mut out, 0);
    u32le(&mut out, 2);
    let record_size = 4 + 16 + 4 + b"a.pdb\0".len();
    u32le(&mut out, size(record_size));
    u32le(&mut out, 0x2040);
    u32le(&mut out, 0x440);
    pad_to(&mut out, 0x440);
    out.extend_from_slice(b"RSDS");
    out.extend_from_slice(&GUID);
    u32le(&mut out, AGE);
    out.extend_from_slice(b"a.pdb\0");
    pad_to(&mut out, 0x600);
    out
}

/// How one DBI module's debug stream is wired up.
pub(super) enum Module {
    /// A module whose C13 stream carries one line row at `.text` offset 0.
    Line(u32),
    /// A module whose stream holds a line subsection longer than the stream.
    CorruptLines,
    /// A module that points at a stream number the PDB does not have.
    MissingStream,
}

/// Module stream: a file checksum entry and one line row for `a.c` at section 1 offset 0.
fn line_stream(line: u32) -> Vec<u8> {
    let mut out = Vec::new();
    // File checksums subsection: name offset 0, no checksum, padded to 4 bytes.
    u32le(&mut out, 0xf4);
    u32le(&mut out, 8);
    u32le(&mut out, 0);
    out.extend_from_slice(&[0, 0, 0, 0]);
    // Lines subsection: header, one block of one line, no columns.
    u32le(&mut out, 0xf2);
    u32le(&mut out, 12 + 12 + 8);
    u32le(&mut out, 0);
    u16le(&mut out, 1);
    u16le(&mut out, 0);
    u32le(&mut out, 3);
    u32le(&mut out, 0);
    u32le(&mut out, 1);
    u32le(&mut out, 12 + 8);
    u32le(&mut out, 0);
    u32le(&mut out, line | 0x8000_0000);
    out
}

/// Module stream whose lines subsection claims more bytes than the stream holds.
fn corrupt_stream() -> Vec<u8> {
    let mut out = Vec::new();
    u32le(&mut out, 0xf2);
    u32le(&mut out, 0x1000);
    out.extend_from_slice(&[0; 8]);
    out
}

/// A `/names` string table holding [`NAMES`].
fn names_stream() -> Vec<u8> {
    let mut out = Vec::new();
    u32le(&mut out, 0xeffe_effe);
    u32le(&mut out, 1);
    u32le(&mut out, size(NAMES.len()));
    out.extend_from_slice(NAMES);
    // The reader requires the remainder to be at least as long as the header plus names.
    out.resize(out.len() + 16, 0);
    out
}

/// PDB info stream: GUID, age and a name map pointing `/names` at `names_stream`.
fn info_stream(names_stream: u32) -> Vec<u8> {
    let mut out = Vec::new();
    u32le(&mut out, 20_000_404);
    u32le(&mut out, 0);
    u32le(&mut out, AGE);
    out.extend_from_slice(&GUID);
    let names = b"/names\0";
    u32le(&mut out, size(names.len()));
    out.extend_from_slice(names);
    // Name map: one entry, one present-bit word, no deleted-bit words.
    u32le(&mut out, 1);
    u32le(&mut out, 1);
    u32le(&mut out, 1);
    u32le(&mut out, 1);
    u32le(&mut out, 0);
    u32le(&mut out, 0);
    u32le(&mut out, names_stream);
    out
}

/// A one-entry section header table describing `.text`.
fn sections_stream() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b".text\0\0\0");
    u32le(&mut out, 0x200);
    u32le(&mut out, TEXT_RVA);
    u32le(&mut out, 0x200);
    pad_to(&mut out, 40);
    out
}

/// DBI stream: header, the module list and an extra-streams block naming the section table.
fn dbi_stream(modules: &[(u16, u32)], sections: u16) -> Vec<u8> {
    let mut list = Vec::new();
    for (stream, c13_size) in modules {
        u32le(&mut list, 0);
        list.extend_from_slice(&[0; 28]);
        u16le(&mut list, 0);
        u16le(&mut list, *stream);
        u32le(&mut list, 0);
        u32le(&mut list, 0);
        u32le(&mut list, *c13_size);
        u16le(&mut list, 0);
        u16le(&mut list, 0);
        u32le(&mut list, 0);
        u32le(&mut list, 0);
        u32le(&mut list, 0);
        list.extend_from_slice(b"m.obj\0m.obj\0");
        while list.len() % 4 != 0 {
            list.push(0);
        }
    }
    let mut out = Vec::new();
    u32le(&mut out, u32::MAX);
    u32le(&mut out, 19_990_903);
    u32le(&mut out, AGE);
    for _ in 0..3 {
        u16le(&mut out, 0xffff);
        u16le(&mut out, 0);
    }
    u32le(&mut out, size(list.len()));
    for size in [0, 0, 0, 0, 0, 12, 0] {
        u32le(&mut out, size);
    }
    u16le(&mut out, 0);
    u16le(&mut out, 0x8664);
    u32le(&mut out, 0);
    out.extend_from_slice(&list);
    // Extra streams: fpo, exception, fixup, omap to/from source, then section headers.
    for _ in 0..5 {
        u16le(&mut out, 0xffff);
    }
    u16le(&mut out, sections);
    out
}

/// A PDB matching [`pe_image`], with the given modules read in order.
pub(super) fn pdb(modules: &[Module]) -> Vec<u8> {
    const FIRST_MODULE: u16 = 7;
    let mut streams: Vec<Vec<u8>> = vec![Vec::new(); usize::from(FIRST_MODULE)];
    let mut records = Vec::new();
    let mut next = FIRST_MODULE;
    for module in modules {
        match module {
            Module::Line(line) => {
                let stream = line_stream(*line);
                records.push((next, size(stream.len())));
                streams.push(stream);
                next += 1;
            }
            Module::CorruptLines => {
                let stream = corrupt_stream();
                records.push((next, size(stream.len())));
                streams.push(stream);
                next += 1;
            }
            Module::MissingStream => records.push((0x7fff, 8)),
        }
    }
    streams[1] = info_stream(5);
    streams[3] = dbi_stream(&records, 6);
    streams[5] = names_stream();
    streams[6] = sections_stream();
    msf(&streams)
}

/// Lay streams out as an MSF 7.0 file: header, two free-map pages, directory, stream pages.
fn msf(streams: &[Vec<u8>]) -> Vec<u8> {
    let page_count = |bytes: usize| bytes.div_ceil(PAGE);
    let mut directory = Vec::new();
    u32le(&mut directory, size(streams.len()));
    for stream in streams {
        u32le(&mut directory, size(stream.len()));
    }
    // Page 0 header, 1-2 free maps, 3 directory page list, then directory and stream pages.
    let directory_pages = page_count(
        directory.len() + 4 * streams.iter().map(|s| page_count(s.len())).sum::<usize>(),
    );
    let mut next_page = 4 + directory_pages;
    let directory_first = 4;
    let mut stream_pages = Vec::new();
    for stream in streams {
        for _ in 0..page_count(stream.len()) {
            u32le(&mut directory, size(next_page));
            next_page += 1;
        }
        stream_pages.push(stream);
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\x00\x00\x00");
    u32le(&mut out, size(PAGE));
    u32le(&mut out, 1);
    u32le(&mut out, size(next_page));
    u32le(&mut out, size(directory.len()));
    u32le(&mut out, 0);
    u32le(&mut out, 3);
    pad_to(&mut out, 4 * PAGE);
    // Page 3 lists the directory's pages.
    let mut list = Vec::new();
    for page in 0..directory_pages {
        u32le(&mut list, size(directory_first + page));
    }
    out[3 * PAGE..3 * PAGE + list.len()].copy_from_slice(&list);
    directory.resize(directory_pages * PAGE, 0);
    out.extend_from_slice(&directory);
    for stream in stream_pages {
        out.extend_from_slice(stream);
        let end = out.len().div_ceil(PAGE) * PAGE;
        pad_to(&mut out, end);
    }
    out
}

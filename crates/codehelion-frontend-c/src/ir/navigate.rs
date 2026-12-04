//! CST traversal predicates shared by the rest of the frontend.
//!
//! Every helper here answers a question about the tree-sitter tree alone:
//! whether a subtree contains a grammar kind, where a declarator's identifier
//! is, whether an identifier stands in callee position, and what text or byte
//! range a node covers.

use codehelion_core::ir::ByteRange;
use tree_sitter::Node;

use super::signature::real_parameter_nodes;

/// The ancestors of the node a cursor walk is at, kept by the walk itself.
///
/// `Node::parent` costs a descent from the tree root, so asking it for every
/// ancestor of every leaf is quadratic in depth per leaf. A walk that already
/// visits nodes top-down pushes and pops them instead.
pub(super) struct Lineage<'t> {
    /// Outermost first; the last entry is the walked node's parent.
    ancestors: Vec<Node<'t>>,
    /// The walked node's previous sibling.
    previous: Option<Node<'t>>,
}

impl<'t> Lineage<'t> {
    /// The lineage of `root`, found once by climbing from it.
    pub(super) fn of(root: Node<'t>) -> Self {
        let mut ancestors = Vec::new();
        let mut current = root.parent();
        while let Some(node) = current {
            ancestors.push(node);
            current = node.parent();
        }
        ancestors.reverse();
        Self {
            ancestors,
            previous: root.prev_sibling(),
        }
    }

    /// The walk entered the children of `parent`.
    pub(super) fn descend(&mut self, parent: Node<'t>) {
        self.ancestors.push(parent);
        self.previous = None;
    }

    /// The walk moved from `from` to its next sibling.
    pub(super) const fn advance(&mut self, from: Node<'t>) {
        self.previous = Some(from);
    }

    /// The walk left a node's children for the node itself.
    pub(super) fn ascend(&mut self) {
        self.previous = self.ancestors.pop();
    }

    pub(super) fn parent(&self) -> Option<Node<'t>> {
        self.ancestors.last().copied()
    }

    pub(super) const fn previous_sibling(&self) -> Option<Node<'t>> {
        self.previous
    }

    /// The ancestors, innermost first.
    pub(super) fn outward(&self) -> impl Iterator<Item = Node<'t>> + '_ {
        self.ancestors.iter().rev().copied()
    }
}

/// Whether `child` is the `default_value` child of its parent, given that
/// parent's `default_value` field. Reading the field once per parent keeps a
/// loop over a wide parent linear.
pub(super) fn is_default_child(default: Option<Node<'_>>, child: Node<'_>) -> bool {
    default.is_some_and(|default| {
        default.start_byte() == child.start_byte() && default.end_byte() == child.end_byte()
    })
}

pub(super) fn contains_kind(node: Node<'_>, wanted: &str) -> bool {
    let mut pending = vec![node];
    while let Some(current) = pending.pop() {
        if current.kind() == wanted {
            return true;
        }
        let default = current.child_by_field_name("default_value");
        let mut cursor = current.walk();
        pending.extend(
            current
                .named_children(&mut cursor)
                .filter(|child| !is_default_child(default, *child)),
        );
    }
    false
}

pub(super) fn contains_header_kind(node: Node<'_>, wanted: &str) -> bool {
    let mut pending = vec![node];
    while let Some(current) = pending.pop() {
        if current.kind() == "default_value" {
            continue;
        }
        if current.kind() == wanted {
            return true;
        }
        let default = current.child_by_field_name("default_value");
        let mut cursor = current.walk();
        pending.extend(
            current
                .named_children(&mut cursor)
                .filter(|child| !is_default_child(default, *child)),
        );
    }
    false
}

pub(super) fn contains_variadic_marker(node: Node<'_>) -> bool {
    let mut pending = vec![node];
    while let Some(current) = pending.pop() {
        if current.kind() == "default_value" {
            continue;
        }
        if current.kind() == "variadic_parameter_declaration" {
            return true;
        }
        let default = current.child_by_field_name("default_value");
        let mut cursor = current.walk();
        pending.extend(
            current
                .named_children(&mut cursor)
                .filter(|child| !is_default_child(default, *child)),
        );
        let mut children = current.walk();
        if current.children(&mut children).any(|child| {
            !is_default_child(default, child) && !child.is_named() && child.kind() == "..."
        }) {
            return true;
        }
    }
    false
}

/// Find the function declarator in the outer declarator chain.
pub(super) fn find_function_declarator(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        if node.kind() == "function_declarator" {
            return Some(node);
        }
        node = node
            .child_by_field_name("declarator")
            .or_else(|| node.named_child(0))?;
    }
}

/// Return the terminal identifier in a declarator, used only to remove a
/// parameter name from its otherwise lossless type/declarator text.
pub(super) fn declarator_leaf(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        match node.kind() {
            "identifier" | "field_identifier" | "type_identifier" | "operator_name"
            | "destructor_name" => return Some(node),
            "qualified_identifier" => node = node.child_by_field_name("name")?,
            "pointer_declarator"
            | "pointer_type_declarator"
            | "reference_declarator"
            | "reference_type_declarator"
            | "parenthesized_declarator"
            | "array_declarator"
            | "function_declarator" => {
                node = node
                    .child_by_field_name("declarator")
                    .or_else(|| node.named_child(0))?;
            }
            _ => return None,
        }
    }
}

pub(super) fn is_call_callee<'t>(node: Node<'t>, lineage: &Lineage<'t>) -> bool {
    let Some(function) = nearest_call_function(node, lineage) else {
        return false;
    };
    if !node_contains(function, node) {
        return false;
    }
    // A parameter reference nested inside `decltype(...)` is an expression
    // operand even when the enclosing expression is itself the qualified call
    // spelling (`decltype(value)::ready()`) or a template function's argument
    // (`check<typename decltype(value)::type>()`).  The outer call's function
    // subtree must not reclassify that inner operand as a callee name.
    if path_contains_kind_until(node, function, "decltype", lineage) {
        return false;
    }
    if function.kind() == "qualified_identifier"
        && function
            .child_by_field_name("scope")
            .is_some_and(|scope| node_contains(scope, node))
    {
        return false;
    }
    if function.kind() == "field_expression" {
        return function
            .child_by_field_name("field")
            .is_some_and(|field| node_contains(field, node));
    }
    true
}

fn path_contains_kind_until<'t>(
    node: Node<'t>,
    ancestor: Node<'_>,
    wanted: &str,
    lineage: &Lineage<'t>,
) -> bool {
    for current in std::iter::once(node).chain(lineage.outward()) {
        if current.kind() == wanted {
            return true;
        }
        if current.start_byte() == ancestor.start_byte()
            && current.end_byte() == ancestor.end_byte()
        {
            return false;
        }
    }
    false
}

pub(super) fn is_direct_parameter_callee<'t>(node: Node<'t>, lineage: &Lineage<'t>) -> bool {
    let Some(function) = nearest_call_function(node, lineage) else {
        return false;
    };
    if !node_contains(function, node) {
        return false;
    }

    // A parameter can be the callable expression through transparent
    // wrappers (`(callback)(x)`, `(*callback)(x)`) or a subscripted callable
    // (`callbacks[index](x)`). Member fields and qualified names are the
    // exception: their identifier leaves are names of the member/namespace,
    // not references to the parameter.
    let mut path = node;
    for parent in lineage.outward() {
        if path.start_byte() == function.start_byte() && path.end_byte() == function.end_byte() {
            return true;
        }
        if !node_contains(function, parent) {
            return false;
        }
        if parent.kind() == "qualified_identifier"
            || (parent.kind() == "field_expression"
                && parent
                    .child_by_field_name("field")
                    .is_some_and(|field| node_contains(field, path)))
        {
            return false;
        }
        path = parent;
    }
    path.start_byte() == function.start_byte() && path.end_byte() == function.end_byte()
}

fn nearest_call_function<'t>(node: Node<'t>, lineage: &Lineage<'t>) -> Option<Node<'t>> {
    for current in lineage.outward() {
        if current.kind() == "call_expression" {
            let function = current.child_by_field_name("function")?;
            // Once the nearest call sees this identifier in its argument
            // list, an enclosing call may contain that whole call as its
            // callee (`factory(callback)(value)`). The identifier is still
            // an argument, never the outer callable, so stop here.
            return node_contains(function, node).then_some(function);
        }
    }
    None
}

/// Return whether a matching parameter spelling is shadowed by a local
/// requires-expression binding. A shadowed reference cannot be alpha-
/// normalized with the outer function parameter map without resolving C++
/// lexical scopes, so the containing signature is rejected conservatively.
pub(super) fn is_shadowed_by_requires_binding(
    lineage: &Lineage<'_>,
    name: &str,
    source: &str,
) -> Result<bool, ()> {
    for current in lineage.outward() {
        if current.kind() == "requires_expression" {
            let Some(parameters) = current.child_by_field_name("parameters") else {
                if contains_kind(current, "parameter_declaration") {
                    return Err(());
                }
                continue;
            };
            for parameter in real_parameter_nodes(parameters) {
                if parameter.has_error() {
                    return Err(());
                }
                let Some(declarator) = parameter.child_by_field_name("declarator") else {
                    continue;
                };
                let Some(binding) = declarator_leaf(declarator) else {
                    if contains_identifier_named(parameter, name, source) {
                        return Err(());
                    }
                    continue;
                };
                if binding.kind() == "identifier"
                    && node_text(&binding, source).is_some_and(|text| text == name)
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn contains_identifier_named(node: Node<'_>, wanted: &str, source: &str) -> bool {
    let mut pending = vec![node];
    while let Some(current) = pending.pop() {
        if current.kind() == "identifier" && node_text(&current, source) == Some(wanted) {
            return true;
        }
        let mut cursor = current.walk();
        pending.extend(current.named_children(&mut cursor));
    }
    false
}

pub(super) fn node_contains(container: Node<'_>, node: Node<'_>) -> bool {
    container.start_byte() <= node.start_byte() && node.end_byte() <= container.end_byte()
}

/// Strip a declarator down to the declared identifier: through pointer,
/// function, parenthesized and reference declarators, and through the `name`
/// field of C++ qualified identifiers. `None` when no identifier is
/// recoverable.
pub(super) fn declarator_identifier<'s>(declarator: Node<'_>, source: &'s str) -> Option<&'s str> {
    let mut current = declarator;
    loop {
        match current.kind() {
            "identifier" | "field_identifier" | "type_identifier" | "operator_name"
            | "destructor_name" => return node_text(&current, source),
            // The grammar folds the parameter list into a conversion
            // operator, so the name stops at its opening parenthesis.
            "operator_cast" => {
                let text = node_text(&current, source)?;
                return Some(text.split('(').next().unwrap_or(text).trim_end());
            }
            // An explicit specialisation is named by the template it
            // specialises, as the Fast frontend names it.
            "qualified_identifier" | "template_function" | "template_method" => {
                current = current.child_by_field_name("name")?;
            }
            "pointer_declarator"
            | "function_declarator"
            | "parenthesized_declarator"
            | "reference_declarator" => {
                current = current
                    .child_by_field_name("declarator")
                    .or_else(|| current.named_child(0))?;
            }
            _ => return None,
        }
    }
}

/// The source text a node covers; empty for a malformed range.
pub(super) fn node_text<'s>(node: &Node<'_>, source: &'s str) -> Option<&'s str> {
    source.get(node.start_byte()..node.end_byte())
}

/// The byte range a CST node covers.
pub(super) fn node_range(node: &Node<'_>) -> ByteRange {
    ByteRange {
        start: node.start_byte(),
        end: node.end_byte(),
    }
}

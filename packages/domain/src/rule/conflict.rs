use crate::Refusal;
use crate::rule::{Access, PathAccess, PathRule, Rule, Transition};

/// Refuses two rules that repeat, hide or silently widen each other.
pub fn check_pair(first: &Rule, second: &Rule) -> Result<(), Refusal> {
    if let (Some((first_reach, first)), Some((second_reach, second))) =
        (first.path_scope(), second.path_scope())
    {
        return check_paths((first_reach, first), (second_reach, second));
    }
    check_execution(first, second)?;
    check_execution(second, first)?;
    let (first, second) = (first.scope(), second.scope());
    if first.class != second.class {
        return Ok(());
    }
    if first.fields == second.fields {
        return Err(repeated());
    }
    check_nested(&first, &second)?;
    check_nested(&second, &first)
}

/// How far a path rule reaches below its path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    File,
    Entry,
    Children,
    Tree,
}

impl Rule {
    fn path_scope(&self) -> Option<(Reach, &PathRule)> {
        match self {
            Self::File(rule) => Some((Reach::File, rule)),
            Self::Directory(rule) => Some((Reach::Entry, rule)),
            Self::Children(rule) => Some((Reach::Children, rule)),
            Self::Folder(rule) => Some((Reach::Tree, rule)),
            _ => None,
        }
    }

    fn scope(&self) -> Scope<'_> {
        match self {
            Self::File(rule)
            | Self::Directory(rule)
            | Self::Children(rule)
            | Self::Folder(rule) => Scope::new(
                "path",
                [Some(&*rule.path)],
                rule.access == PathAccess::Block,
            ),
            Self::Execute(rule) => Scope::new(
                "execute",
                [Some(&*rule.path)],
                rule.transition == Transition::Block,
            ),
            Self::Network(rule) => Scope::new(
                "network",
                [
                    rule.family.map(|family| family.word()),
                    rule.transport.map(|transport| transport.word()),
                ],
                rule.access.is_block(),
            ),
            Self::Unix(rule) => {
                Scope::new("unix", [Some(rule.action.word()), Some(&*rule.name)], false)
            }
            Self::Dbus(rule) => Scope::new(
                "dbus",
                [
                    Some(rule.bus.word()),
                    Some(rule.action.word()),
                    rule.name.as_deref(),
                    rule.path.as_deref(),
                    rule.interface.as_deref(),
                    rule.member.as_deref(),
                ],
                rule.access.is_block(),
            ),
            Self::Signal(rule) => Scope::new(
                "signal",
                [
                    Some(rule.action.word()),
                    Some(&*rule.peer),
                    rule.signal.map(|signal| signal.word()),
                ],
                rule.access.is_block(),
            ),
            Self::Ptrace(rule) => Scope::new(
                "ptrace",
                [Some(rule.action.word()), Some(&*rule.peer)],
                rule.access.is_block(),
            ),
            Self::Capability(rule) => Scope::new(
                "capability",
                [Some(rule.name.word())],
                rule.access.is_block(),
            ),
            Self::Mount(rule) => Scope::new(
                "mount",
                [
                    Some(&*rule.filesystem),
                    Some(&*rule.source),
                    Some(&*rule.target),
                ],
                rule.access.is_block(),
            ),
            Self::Bind(rule) => Scope::new(
                "bind",
                [Some(&*rule.source), Some(&*rule.target)],
                rule.access.is_block(),
            ),
            Self::Unmount(rule) => {
                Scope::new("unmount", [Some(&*rule.target)], rule.access.is_block())
            }
            Self::Userns(rule) => Scope::new("userns", [], rule.access.is_block()),
            Self::IoUring(rule) => Scope::new(
                "io_uring",
                [Some(rule.action.word())],
                rule.access.is_block(),
            ),
            Self::Limit(rule) => Scope::new("limit", [Some(rule.resource.word())], false),
            Self::Abstraction(rule) => Scope::new("abstraction", [Some(&*rule.name)], false),
            Self::Set(rule) => Scope::new("set", [Some(&*rule.name)], false),
        }
    }
}

impl Access {
    fn is_block(self) -> bool {
        self == Self::Block
    }
}

/// What a rule matches. An empty field matches anything.
struct Scope<'rule> {
    class: &'static str,
    fields: Vec<Option<&'rule str>>,
    is_block: bool,
}

impl<'rule> Scope<'rule> {
    fn new<const COUNT: usize>(
        class: &'static str,
        fields: [Option<&'rule str>; COUNT],
        is_block: bool,
    ) -> Self {
        Self {
            class,
            fields: fields.into(),
            is_block,
        }
    }

    fn covers(&self, other: &Self) -> bool {
        self.fields
            .iter()
            .zip(&other.fields)
            .all(|(outer, inner)| outer.is_none() || outer == inner)
    }
}

fn check_nested(outer: &Scope, inner: &Scope) -> Result<(), Refusal> {
    if !outer.covers(inner) || (inner.is_block && !outer.is_block) {
        return Ok(());
    }
    Err(if outer.is_block {
        hidden()
    } else {
        Refusal::new("A broader rule already allows this. Narrow that rule first.")
    })
}

/// A blocked path also blocks running the programs in it.
fn check_execution(outer: &Rule, inner: &Rule) -> Result<(), Refusal> {
    if let (Some((reach, path)), Rule::Execute(program)) = (outer.path_scope(), inner)
        && path.access == PathAccess::Block
        && program.transition != Transition::Block
        && (reach.contains(&path.path, &program.path, Reach::File)
            || (reach == Reach::File && path.path == program.path))
    {
        return Err(hidden());
    }
    Ok(())
}

impl Reach {
    fn contains(self, path: &str, inner: &str, inner_reach: Self) -> bool {
        let Some(relative) = inner
            .strip_prefix(path)
            .and_then(|relative| relative.strip_prefix('/'))
        else {
            return false;
        };
        match self {
            Self::File | Self::Entry => false,
            Self::Children => inner_reach == Self::File && !relative.contains('/'),
            Self::Tree => true,
        }
    }
}

fn check_paths(
    (first_reach, first): (Reach, &PathRule),
    (second_reach, second): (Reach, &PathRule),
) -> Result<(), Refusal> {
    if first.path == second.path {
        return Err(repeated());
    }
    let ((outer_reach, outer), (inner_reach, inner)) = if first.path.len() < second.path.len() {
        ((first_reach, first), (second_reach, second))
    } else {
        ((second_reach, second), (first_reach, first))
    };
    let is_nested = inner
        .path
        .strip_prefix(&outer.path)
        .is_some_and(|relative| relative.starts_with('/'));
    if is_nested && outer_reach == Reach::File {
        return Err(Refusal::new(
            "A file cannot contain another path. Check the selected folder.",
        ));
    }
    if !outer_reach.contains(&outer.path, &inner.path, inner_reach) {
        return Ok(());
    }
    if outer.access == PathAccess::Block {
        return Err(hidden());
    }
    if inner.access != PathAccess::Block {
        return Err(Refusal::new(
            "This path overlaps a folder rule. Narrow that rule or choose Block Access for an exception.",
        ));
    }
    Ok(())
}

fn repeated() -> Refusal {
    Refusal::new("This already has a rule. Edit or remove it first.")
}

fn hidden() -> Refusal {
    Refusal::new("A broader block already covers this. Narrow that block first.")
}

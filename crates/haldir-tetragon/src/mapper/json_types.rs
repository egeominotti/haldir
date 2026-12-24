use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use super::eval::NormalizedArg;

/// String wrapper that borrows directly from the JSON input buffer whenever no escape
/// sequences are present, falling back to `Cow::Owned` seamlessly on escaped JSON strings.
#[derive(Debug, Default)]
pub(super) struct BorrowedStr<'a>(Cow<'a, str>);

impl BorrowedStr<'_> {
    pub(super) fn as_str(&self) -> &str {
        self.0.as_ref()
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for BorrowedStr<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct CowStrVisitor;

        impl<'de> Visitor<'de> for CowStrVisitor {
            type Value = Cow<'de, str>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                v: &'de str,
            ) -> Result<Self::Value, E> {
                Ok(Cow::Borrowed(v))
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Cow::Owned(v.to_owned()))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(Cow::Owned(v))
            }
        }

        let cow: Cow<'a, str> = deserializer.deserialize_str(CowStrVisitor)?;
        Ok(Self(cow))
    }
}

/// Small-buffer container for `args` on Tetragon JSON probe events.
/// Keeps up to 4 arguments inline on the stack (zero heap allocations for normal kprobe/LSM
/// events) and transparently spills to a `Vec` when a probe carries more than 4 arguments.
// Intentionally inline up to 4 kprobe args on the stack to avoid heap allocs per ignored event.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Default)]
pub(super) enum JsonArgs<'a> {
    #[default]
    Empty,
    Inline {
        items: [Option<JsonKprobeArgument<'a>>; 4],
        len: usize,
    },
    Heap(Vec<JsonKprobeArgument<'a>>),
}

impl<'a> JsonArgs<'a> {
    fn push(&mut self, arg: JsonKprobeArgument<'a>) {
        match self {
            Self::Empty => {
                *self = Self::Inline {
                    items: [Some(arg), None, None, None],
                    len: 1,
                };
            }
            Self::Inline { items, len } if *len < items.len() => {
                if let Some(slot) = items.get_mut(*len) {
                    *slot = Some(arg);
                    *len += 1;
                }
            }
            Self::Inline { items, len } => {
                let mut vec = Vec::with_capacity(*len + 4);
                for slot in items.iter_mut().take(*len) {
                    if let Some(item) = slot.take() {
                        vec.push(item);
                    }
                }
                vec.push(arg);
                *self = Self::Heap(vec);
            }
            Self::Heap(vec) => vec.push(arg),
        }
    }

    pub(super) fn iter(&self) -> JsonArgsIter<'_, 'a> {
        match self {
            Self::Empty => JsonArgsIter::Empty,
            Self::Inline { items, len } => {
                JsonArgsIter::Inline(items.get(..*len).unwrap_or(&[]).iter())
            }
            Self::Heap(vec) => JsonArgsIter::Heap(vec.iter()),
        }
    }
}

#[derive(Clone)]
pub(super) enum JsonArgsIter<'s, 'a> {
    Empty,
    Inline(std::slice::Iter<'s, Option<JsonKprobeArgument<'a>>>),
    Heap(std::slice::Iter<'s, JsonKprobeArgument<'a>>),
}

impl<'s, 'a> Iterator for JsonArgsIter<'s, 'a> {
    type Item = &'s JsonKprobeArgument<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::Inline(it) => it.next().and_then(Option::as_ref),
            Self::Heap(it) => it.next(),
        }
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for JsonArgs<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ArgsVisitor<'a>(PhantomData<&'a ()>);

        impl<'de: 'a, 'a> Visitor<'de> for ArgsVisitor<'a> {
            type Value = JsonArgs<'a>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence of kprobe arguments")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut args = JsonArgs::Empty;
                while let Some(arg) = seq.next_element::<JsonKprobeArgument<'a>>()? {
                    args.push(arg);
                }
                Ok(args)
            }
        }

        deserializer.deserialize_seq(ArgsVisitor(PhantomData))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ArgPriority { Exec = 0, String = 1, Sock = 2, Path = 3, File = 4 }

#[derive(Debug)]
pub(super) enum NormalizedJsonArg<'a> {
    Path(BorrowedStr<'a>),
    Sock(BorrowedStr<'a>),
    Exec(BorrowedStr<'a>),
}

#[derive(Debug, Default)]
pub(super) struct JsonKprobeArgument<'a> {
    arg: Option<(ArgPriority, NormalizedJsonArg<'a>)>,
}

impl JsonKprobeArgument<'_> {
    pub(super) fn as_normalized(&self) -> Option<NormalizedArg<'_>> {
        match self.arg.as_ref().map(|(_, a)| a) {
            Some(NormalizedJsonArg::Path(p)) => Some(NormalizedArg::Path(p.as_str())),
            Some(NormalizedJsonArg::Sock(daddr)) => Some(NormalizedArg::Sock { daddr: daddr.as_str() }),
            Some(NormalizedJsonArg::Exec(p)) => Some(NormalizedArg::Exec(p.as_str())),
            None => None,
        }
    }
}

enum ArgField { StringArg, FileArg, PathArg, SockArg, ExecArg, Ignore }

impl<'de> Deserialize<'de> for ArgField {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = ArgField;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("kprobe argument field identifier") }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "string_arg" => ArgField::StringArg, "file_arg" => ArgField::FileArg,
                    "path_arg" => ArgField::PathArg, "sock_arg" => ArgField::SockArg,
                    "linux_binprm_arg" => ArgField::ExecArg,
                    _ => ArgField::Ignore,
                })
            }
        }
        d.deserialize_identifier(V)
    }
}

fn mark_seen<E: de::Error>(seen: &mut u8, bit: u8, name: &'static str) -> Result<(), E> {
    if *seen & bit != 0 { return Err(E::duplicate_field(name)); }
    *seen |= bit;
    Ok(())
}

fn put_arg<'a>(slot: &mut Option<(ArgPriority, NormalizedJsonArg<'a>)>, prio: ArgPriority, val: NormalizedJsonArg<'a>) {
    if slot.as_ref().is_none_or(|(p, _)| prio > *p) { *slot = Some((prio, val)); }
}

impl<'de: 'a, 'a> Deserialize<'de> for JsonKprobeArgument<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ArgVisitor<'a>(PhantomData<&'a ()>);
        impl<'de: 'a, 'a> Visitor<'de> for ArgVisitor<'a> {
            type Value = JsonKprobeArgument<'a>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a kprobe argument object") }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let (mut seen, mut arg) = (0u8, None);
                while let Some(field) = map.next_key::<ArgField>()? {
                    match field {
                        ArgField::StringArg => {
                            mark_seen(&mut seen, 1, "string_arg")?;
                            if let Some(s) = map.next_value::<Option<BorrowedStr<'a>>>()? {
                                put_arg(&mut arg, ArgPriority::String, NormalizedJsonArg::Path(s));
                            }
                        }
                        ArgField::FileArg => {
                            mark_seen(&mut seen, 2, "file_arg")?;
                            if let Some(f) = map.next_value::<Option<JsonKprobeFileLike<'a>>>()? {
                                put_arg(&mut arg, ArgPriority::File, NormalizedJsonArg::Path(f.path));
                            }
                        }
                        ArgField::PathArg => {
                            mark_seen(&mut seen, 4, "path_arg")?;
                            if let Some(p) = map.next_value::<Option<JsonKprobeFileLike<'a>>>()? {
                                put_arg(&mut arg, ArgPriority::Path, NormalizedJsonArg::Path(p.path));
                            }
                        }
                        ArgField::SockArg => {
                            mark_seen(&mut seen, 8, "sock_arg")?;
                            if let Some(s) = map.next_value::<Option<JsonKprobeSock<'a>>>()? {
                                put_arg(&mut arg, ArgPriority::Sock, NormalizedJsonArg::Sock(s.daddr));
                            }
                        }
                        ArgField::ExecArg => {
                            mark_seen(&mut seen, 16, "linux_binprm_arg")?;
                            if let Some(e) = map.next_value::<Option<JsonKprobeFileLike<'a>>>()? {
                                put_arg(&mut arg, ArgPriority::Exec, NormalizedJsonArg::Exec(e.path));
                            }
                        }
                        ArgField::Ignore => { let _ = map.next_value::<IgnoredAny>()?; }
                    }
                }
                Ok(JsonKprobeArgument { arg })
            }
        }
        deserializer.deserialize_map(ArgVisitor(PhantomData))
    }
}

#[derive(Debug, Deserialize)]
struct JsonKprobeFileLike<'a> { #[serde(default, borrow)] path: BorrowedStr<'a> }

#[derive(Debug, Deserialize)]
struct JsonKprobeSock<'a> { #[serde(default, borrow)] daddr: BorrowedStr<'a> }

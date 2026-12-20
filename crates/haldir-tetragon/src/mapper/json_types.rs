use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use super::json_schema::JsonKprobeArgument;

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

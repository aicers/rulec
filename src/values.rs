//! The value forms shared by the [`Event`](crate::Event) implementations.

use std::{borrow::Cow, net::IpAddr};

use crate::event::FieldValue;

/// One string value.
pub(crate) fn text(value: &str) -> Vec<FieldValue<'_>> {
    vec![FieldValue::Bytes(Cow::Borrowed(value.as_bytes()))]
}

/// One byte value.
pub(crate) fn bytes(value: &[u8]) -> Vec<FieldValue<'_>> {
    vec![FieldValue::Bytes(Cow::Borrowed(value))]
}

/// One integer value of a type that fits in `i64`.
pub(crate) fn int<'a>(value: impl Into<i64>) -> Vec<FieldValue<'a>> {
    vec![FieldValue::Int(value.into())]
}

/// One integer value of a type that may not fit in `i64`: its decimal
/// text if it does not.
pub(crate) fn wide<'a, T>(value: T) -> Vec<FieldValue<'a>>
where
    T: Copy + TryInto<i64> + ToString,
{
    vec![wide_value(value)]
}

/// The value [`wide`] gives, for one element of a list.
pub(crate) fn wide_value<'a, T>(value: T) -> FieldValue<'a>
where
    T: Copy + TryInto<i64> + ToString,
{
    match value.try_into() {
        Ok(v) => FieldValue::Int(v),
        Err(_) => FieldValue::Bytes(Cow::Owned(value.to_string().into_bytes())),
    }
}

/// One `true` or `false` value.
pub(crate) fn flag<'a>(value: bool) -> Vec<FieldValue<'a>> {
    let text: &'static [u8] = if value { b"true" } else { b"false" };
    vec![FieldValue::Bytes(Cow::Borrowed(text))]
}

/// One address value.
pub(crate) fn addr<'a>(value: IpAddr) -> Vec<FieldValue<'a>> {
    vec![FieldValue::Addr(value)]
}

/// One value per string of a list, in order.
pub(crate) fn texts<'a>(values: impl IntoIterator<Item = &'a String>) -> Vec<FieldValue<'a>> {
    values
        .into_iter()
        .map(|v| FieldValue::Bytes(Cow::Borrowed(v.as_bytes())))
        .collect()
}

/// One value per integer of a list, in order.
pub(crate) fn ints<'a, T: Copy + Into<i64>>(values: &[T]) -> Vec<FieldValue<'a>> {
    values.iter().map(|&v| FieldValue::Int(v.into())).collect()
}

/// One derived value, or none.
pub(crate) fn derived<'a>(value: Option<Vec<u8>>) -> Vec<FieldValue<'a>> {
    value
        .map(|v| vec![FieldValue::Bytes(Cow::Owned(v))])
        .unwrap_or_default()
}

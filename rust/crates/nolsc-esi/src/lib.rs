// SPDX-License-Identifier: GPL-3.0-or-later
use std::collections::HashMap;

use memchr::{memchr, memmem};
use nolsc_ffi_common::{
    ffi_guard, free_buf, slice_from_raw, write_out_vec, NolscBuf, NOLSC_ERR_INVALID_ARG, NOLSC_OK,
};
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EsiSegment {
    Literal {
        start: usize,
        end: usize,
    },
    Include {
        src: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_tag: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ttl: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        onerror: Option<String>,
    },
    Inline {
        name: String,
        fetchable: bool,
        start: usize,
        end: usize,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct EsiPlan {
    pub has_esi: bool,
    pub segments: Vec<EsiSegment>,
}

/// Case-insensitive ASCII prefix match at `pos`.
#[inline]
fn starts_with_ignore_ascii_case(haystack: &[u8], pos: usize, needle: &[u8]) -> bool {
    if pos + needle.len() > haystack.len() {
        return false;
    }
    haystack[pos..pos + needle.len()].eq_ignore_ascii_case(needle)
}

/// Find case-insensitive needle starting from `from`.
fn find_ignore_ascii_case(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || from + needle.len() > haystack.len() {
        return None;
    }
    let first_lower = needle[0].to_ascii_lowercase();
    let first_upper = needle[0].to_ascii_uppercase();
    let mut i = from;
    while i + needle.len() <= haystack.len() {
        let b = haystack[i];
        if (b == first_lower || b == first_upper)
            && haystack[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Find the end `>` of an opening/self-closing tag, respecting single & double quoted attributes.
fn find_tag_end(input: &[u8], start: usize) -> Option<(usize, bool)> {
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < input.len() {
        let b = input[i];
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    // Check if preceded by `/` (ignoring whitespace)
                    let mut j = i;
                    while j > start && input[j - 1].is_ascii_whitespace() {
                        j -= 1;
                    }
                    let self_closing = j > start && input[j - 1] == b'/';
                    return Some((i, self_closing));
                }
            }
        }
        i += 1;
    }
    None
}

/// Parse HTML-like tag attributes (key="val", key='val', key=val) into lowercase key map.
fn parse_attrs(raw: &[u8]) -> HashMap<String, String> {
    let mut attrs = HashMap::new();
    let mut i = 0;
    let len = raw.len();

    while i < len {
        while i < len && (raw[i].is_ascii_whitespace() || raw[i] == b'/') {
            i += 1;
        }
        if i >= len {
            break;
        }
        let key_start = i;
        while i < len && !raw[i].is_ascii_whitespace() && raw[i] != b'=' && raw[i] != b'/' {
            i += 1;
        }
        if i == key_start {
            i += 1;
            continue;
        }
        let key = String::from_utf8_lossy(&raw[key_start..i]).to_ascii_lowercase();
        while i < len && raw[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < len && raw[i] == b'=' {
            i += 1;
            while i < len && raw[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && (raw[i] == b'"' || raw[i] == b'\'') {
                let q = raw[i];
                i += 1;
                let val_start = i;
                while i < len && raw[i] != q {
                    i += 1;
                }
                let val = String::from_utf8_lossy(&raw[val_start..i]).into_owned();
                if i < len && raw[i] == q {
                    i += 1;
                }
                attrs.insert(key, val);
            } else {
                let val_start = i;
                while i < len && !raw[i].is_ascii_whitespace() && raw[i] != b'/' {
                    i += 1;
                }
                let val = String::from_utf8_lossy(&raw[val_start..i]).into_owned();
                attrs.insert(key, val);
            }
        } else {
            attrs.insert(key, String::new());
        }
    }
    attrs
}

fn push_literal(segments: &mut Vec<EsiSegment>, start: usize, end: usize) {
    if end <= start {
        return;
    }
    if let Some(EsiSegment::Literal { end: prev_end, .. }) = segments.last_mut() {
        if *prev_end == start {
            *prev_end = end;
            return;
        }
    }
    segments.push(EsiSegment::Literal { start, end });
}

/// Linearly parse `input` between `range_start..range_end`, writing segments into `segments`.
fn scan_range(
    input: &[u8],
    range_start: usize,
    range_end: usize,
    segments: &mut Vec<EsiSegment>,
    has_esi: &mut bool,
) {
    let slice = &input[range_start..range_end];
    let mut pos = 0usize;
    let mut lit_start = 0usize;

    while pos < slice.len() {
        let Some(rel_lt) = memchr(b'<', &slice[pos..]) else {
            break;
        };
        let lt = pos + rel_lt;

        // 1) <!--esi ... --> comment wrapper
        if starts_with_ignore_ascii_case(slice, lt, b"<!--esi")
            && (lt + 7 == slice.len()
                || slice[lt + 7].is_ascii_whitespace()
                || slice[lt + 7] == b'-')
        {
            if let Some(rel_close) = memmem::find(&slice[lt + 7..], b"-->") {
                push_literal(segments, range_start + lit_start, range_start + lt);
                *has_esi = true;
                let inner_abs_start = range_start + lt + 7;
                let inner_abs_end = range_start + lt + 7 + rel_close;
                scan_range(input, inner_abs_start, inner_abs_end, segments, has_esi);
                pos = lt + 7 + rel_close + 3;
                lit_start = pos;
                continue;
            }
        }

        // 2) <esi:include ...>
        if starts_with_ignore_ascii_case(slice, lt, b"<esi:include")
            && lt + 12 < slice.len()
            && (slice[lt + 12].is_ascii_whitespace() || slice[lt + 12] == b'/' || slice[lt + 12] == b'>')
        {
            if let Some((tag_end, self_closing)) = find_tag_end(slice, lt + 12) {
                let mut next_pos = tag_end + 1;
                if !self_closing {
                    if let Some(close_pos) = find_ignore_ascii_case(slice, next_pos, b"</esi:include>") {
                        next_pos = close_pos + b"</esi:include>".len();
                    }
                }
                let attr_end = if self_closing {
                    // strip trailing `/`
                    let mut e = tag_end;
                    while e > lt + 12 && slice[e - 1].is_ascii_whitespace() {
                        e -= 1;
                    }
                    if e > lt + 12 && slice[e - 1] == b'/' {
                        e - 1
                    } else {
                        tag_end
                    }
                } else {
                    tag_end
                };
                let attrs = parse_attrs(&slice[lt + 12..attr_end]);
                if let Some(src) = attrs.get("src").filter(|s| !s.is_empty()) {
                    push_literal(segments, range_start + lit_start, range_start + lt);
                    *has_esi = true;
                    let ttl = attrs.get("ttl").and_then(|v| v.parse::<u64>().ok());
                    segments.push(EsiSegment::Include {
                        src: src.clone(),
                        cache_control: attrs.get("cache-control").cloned(),
                        cache_tag: attrs.get("cache-tag").cloned(),
                        ttl,
                        onerror: attrs.get("onerror").cloned(),
                    });
                    pos = next_pos;
                    lit_start = pos;
                    continue;
                }
            }
        }

        // 3) <esi:inline name="..." fetchable="yes|no">...</esi:inline>
        if starts_with_ignore_ascii_case(slice, lt, b"<esi:inline")
            && lt + 11 < slice.len()
            && (slice[lt + 11].is_ascii_whitespace() || slice[lt + 11] == b'>')
        {
            if let Some((tag_end, self_closing)) = find_tag_end(slice, lt + 11) {
                let attrs = parse_attrs(&slice[lt + 11..tag_end]);
                let name = attrs.get("name").cloned().unwrap_or_default();
                let fetchable = attrs
                    .get("fetchable")
                    .map(|v| v.eq_ignore_ascii_case("yes") || v == "1" || v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                if self_closing {
                    push_literal(segments, range_start + lit_start, range_start + lt);
                    *has_esi = true;
                    segments.push(EsiSegment::Inline {
                        name,
                        fetchable,
                        start: range_start + tag_end + 1,
                        end: range_start + tag_end + 1,
                    });
                    pos = tag_end + 1;
                    lit_start = pos;
                    continue;
                } else if let Some(close_pos) = find_ignore_ascii_case(slice, tag_end + 1, b"</esi:inline>") {
                    push_literal(segments, range_start + lit_start, range_start + lt);
                    *has_esi = true;
                    segments.push(EsiSegment::Inline {
                        name,
                        fetchable,
                        start: range_start + tag_end + 1,
                        end: range_start + close_pos,
                    });
                    pos = close_pos + b"</esi:inline>".len();
                    lit_start = pos;
                    continue;
                }
            }
        }

        // 4) <esi:remove>...</esi:remove>
        if starts_with_ignore_ascii_case(slice, lt, b"<esi:remove")
            && lt + 11 < slice.len()
            && (slice[lt + 11].is_ascii_whitespace() || slice[lt + 11] == b'/' || slice[lt + 11] == b'>')
        {
            if let Some((tag_end, self_closing)) = find_tag_end(slice, lt + 11) {
                let next_pos = if self_closing {
                    Some(tag_end + 1)
                } else {
                    find_ignore_ascii_case(slice, tag_end + 1, b"</esi:remove>")
                        .map(|c| c + b"</esi:remove>".len())
                };
                if let Some(np) = next_pos {
                    push_literal(segments, range_start + lit_start, range_start + lt);
                    *has_esi = true;
                    pos = np;
                    lit_start = pos;
                    continue;
                }
            }
        }

        // 5) <esi:comment ... />
        if starts_with_ignore_ascii_case(slice, lt, b"<esi:comment")
            && lt + 12 < slice.len()
            && (slice[lt + 12].is_ascii_whitespace() || slice[lt + 12] == b'/' || slice[lt + 12] == b'>')
        {
            if let Some((tag_end, self_closing)) = find_tag_end(slice, lt + 12) {
                let next_pos = if self_closing {
                    Some(tag_end + 1)
                } else {
                    find_ignore_ascii_case(slice, tag_end + 1, b"</esi:comment>")
                        .map(|c| c + b"</esi:comment>".len())
                        .or(Some(tag_end + 1))
                };
                if let Some(np) = next_pos {
                    push_literal(segments, range_start + lit_start, range_start + lt);
                    *has_esi = true;
                    pos = np;
                    lit_start = pos;
                    continue;
                }
            }
        }

        pos = lt + 1;
    }

    push_literal(segments, range_start + lit_start, range_end);
}

pub fn parse_esi(input: &[u8]) -> EsiPlan {
    let mut segments = Vec::new();
    let mut has_esi = false;
    scan_range(input, 0, input.len(), &mut segments, &mut has_esi);
    EsiPlan { has_esi, segments }
}

/// Parse HTML/ESI payload and return JSON `EsiPlan` in `out_json_buf`.
#[no_mangle]
pub unsafe extern "C" fn nolsc_esi_parse(
    html_ptr: *const u8,
    html_len: usize,
    out_json_buf: *mut NolscBuf,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        if out_json_buf.is_null() {
            return Err((NOLSC_ERR_INVALID_ARG, "out_json_buf is null".to_string()));
        }
        let html = slice_from_raw(html_ptr, html_len)
            .map_err(|c| (c, "invalid html_ptr".to_string()))?;
        let plan = parse_esi(html);
        let json = serde_json::to_vec(&plan)
            .map_err(|e| (NOLSC_ERR_INVALID_ARG, format!("json encode failed: {e}")))?;
        write_out_vec(out_json_buf, json);
        Ok(NOLSC_OK)
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_esi_free_buf(buf: NolscBuf) {
    free_buf(buf);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_plain_html_has_no_esi() {
        let html = b"<html><body><h1>No ESI</h1></body></html>";
        let plan = parse_esi(html);
        assert!(!plan.has_esi);
        assert_eq!(
            plan.segments,
            vec![EsiSegment::Literal {
                start: 0,
                end: html.len()
            }]
        );
    }

    #[test]
    fn test_include_remove_comment_and_wrapper() {
        let html = br#"<header><esi:comment text="nav" /></header><!--esi <esi:include src="/_esi/nav?v=1" cache-control="private,max-age=60" cache-tag="nav,user" ttl="60" onerror="continue" /> --><esi:remove><div>fallback</div></esi:remove><footer>end</footer>"#;
        let plan = parse_esi(html);
        assert!(plan.has_esi);
        assert_eq!(plan.segments.len(), 6);
        assert_eq!(
            plan.segments[0],
            EsiSegment::Literal { start: 0, end: 8 }
        );
        match &plan.segments[3] {
            EsiSegment::Include {
                src,
                cache_control,
                cache_tag,
                ttl,
                onerror,
            } => {
                assert_eq!(src, "/_esi/nav?v=1");
                assert_eq!(cache_control.as_deref(), Some("private,max-age=60"));
                assert_eq!(cache_tag.as_deref(), Some("nav,user"));
                assert_eq!(*ttl, Some(60));
                assert_eq!(onerror.as_deref(), Some("continue"));
            }
            other => panic!("unexpected segment: {other:?}"),
        }
        assert_eq!(
            plan.segments[5],
            EsiSegment::Literal {
                start: html.len() - b"<footer>end</footer>".len(),
                end: html.len()
            }
        );
    }

    #[test]
    fn test_inline_and_non_self_closing_include() {
        let html = br#"A<esi:inline name="cart" fetchable="yes"><span>3 items</span></esi:inline>B<ESI:INCLUDE SRC='/_esi/box'></ESI:INCLUDE>C"#;
        let plan = parse_esi(html);
        assert!(plan.has_esi);
        assert!(matches!(
            &plan.segments[1],
            EsiSegment::Inline { name, fetchable: true, start, end }
            if name == "cart" && &html[*start..*end] == b"<span>3 items</span>"
        ));
        assert!(matches!(
            &plan.segments[3],
            EsiSegment::Include { src, .. } if src == "/_esi/box"
        ));
    }

    #[test]
    fn test_malformed_unclosed_tags_handled_safely() {
        let html = b"<div><esi:include src='/ok' /><esi:remove>unclosed";
        let plan = parse_esi(html);
        assert!(plan.has_esi);
        assert!(plan.segments.iter().any(|s| matches!(s, EsiSegment::Include { .. })));
    }
}

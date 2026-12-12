//! Cursor pagination (docs/api/v1.md, "Pagination").
//!
//! Lists are newest first. Ids are UUIDv7, so ordering by id is ordering by creation time,
//! and the cursor is the id of the last item of the previous page.

/// Largest page the store returns, whatever the request asks for.
pub const MAX_PAGE_LIMIT: u32 = 100;
/// Page size when the API request names none.
pub const DEFAULT_PAGE_LIMIT: u32 = 20;

/// Which page to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRequest<C> {
    /// Items per page. The API validates 1..=100; the store clamps to that range as well.
    pub limit: u32,
    /// The `next_cursor` of the previous page: only items older than it are returned.
    pub cursor: Option<C>,
}

impl<C> PageRequest<C> {
    /// The first page with `limit` items.
    #[must_use]
    pub const fn first(limit: u32) -> Self {
        Self {
            limit,
            cursor: None,
        }
    }

    /// The page after `cursor`.
    #[must_use]
    pub const fn after(limit: u32, cursor: C) -> Self {
        Self {
            limit,
            cursor: Some(cursor),
        }
    }

    /// The limit clamped to `1..=MAX_PAGE_LIMIT`.
    #[must_use]
    pub fn effective_limit(&self) -> u32 {
        self.limit.clamp(1, MAX_PAGE_LIMIT)
    }

    /// The SQL `LIMIT`: one more than the page size, to learn whether more items exist.
    pub(crate) fn fetch_limit(&self) -> i64 {
        i64::from(self.effective_limit()) + 1
    }
}

impl<C> Default for PageRequest<C> {
    fn default() -> Self {
        Self::first(DEFAULT_PAGE_LIMIT)
    }
}

/// One page of a list.
#[derive(Debug, Clone, PartialEq)]
pub struct Page<T, C> {
    /// The items, newest first.
    pub items: Vec<T>,
    /// Whether older items exist.
    pub has_more: bool,
    /// The cursor for the next page; `Some` exactly when `has_more`.
    pub next_cursor: Option<C>,
}

impl<T, C> Page<T, C> {
    /// Builds a page from up to `limit + 1` fetched items.
    pub(crate) fn from_fetched(
        mut items: Vec<T>,
        request_limit: u32,
        cursor_of: impl Fn(&T) -> C,
    ) -> Self {
        let limit = usize::try_from(request_limit).unwrap_or(usize::MAX);
        let has_more = items.len() > limit;
        items.truncate(limit);
        let next_cursor = if has_more {
            items.last().map(cursor_of)
        } else {
            None
        };
        Self {
            items,
            has_more,
            next_cursor,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_are_clamped() {
        assert_eq!(PageRequest::<u32>::first(0).effective_limit(), 1);
        assert_eq!(PageRequest::<u32>::first(500).effective_limit(), 100);
        assert_eq!(PageRequest::<u32>::first(20).fetch_limit(), 21);
        assert_eq!(PageRequest::<u32>::default().limit, DEFAULT_PAGE_LIMIT);
    }

    #[test]
    fn a_full_extra_item_means_more() {
        let page = Page::from_fetched(vec![5, 4, 3], 2, |item| *item);
        assert_eq!(page.items, vec![5, 4]);
        assert!(page.has_more);
        assert_eq!(page.next_cursor, Some(4));

        let last = Page::from_fetched(vec![2, 1], 2, |item| *item);
        assert_eq!(last.items, vec![2, 1]);
        assert!(!last.has_more);
        assert_eq!(last.next_cursor, None);
    }
}

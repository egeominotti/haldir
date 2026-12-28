//! The room in which requests wait for a slot. Each of them costs memory, and 200 HTTP/2 connections can bring
//! 12,000 within a second.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, Uri};
use tokio::sync::oneshot;

use crate::places::{Places, Table};
use crate::queue::{BEGUN, CAME, Come, Queue, Request, Waiting, behind};
use crate::slots::FOR_NEWCOMERS;

/// How much of its body a request brings along that the WAF has read.
#[derive(Clone, Copy)]
pub(crate) struct ReadAhead(pub(crate) usize);

/// About so much memory a request takes that waits.
const ONE: usize = 12 * 1024;

/// For so many requests there is room for each slot. A browser asks for all the pictures of a page at once, and with two
/// for each slot, a site that had enough of them refused every third page with thirty pictures.
pub(crate) const FOR_EACH_SLOT: usize = 8;

/// So much a header takes besides its value. One with a name of two letters and no value takes 250 bytes, and a head of
/// 16 KiB over HTTP/2 can be 480 of them: one address had Haldir killed for its memory with requests that waited.
const HEADER: usize = 256;

/// The room for one request, with so much more for its head and the part of its body.
pub(crate) fn room_for(uri: &Uri, headers: &HeaderMap, read_ahead: Option<&ReadAhead>) -> usize {
    let address = uri.path_and_query().map_or(0, |path| path.as_str().len());
    let head = headers.values().map(|value| HEADER + value.len()).sum::<usize>();
    1 + (address + head + read_ahead.map_or(0, |read| read.0)) / ONE
}

/// So long it is remembered whose turn came last. To find that out takes a look at everybody who waits.
const REMEMBERED: Duration = Duration::from_millis(20);

/// No turn of those who may have to go comes after the first of these, as of the second.
pub(crate) type LastTurn = Option<(Instant, Instant)>;

impl Places {
    /// Gives a request a slot, or lets it wait, also while its client has its `share` of them. Then it takes `size` of the
    /// `room` for all. When that is full, the request whose turn comes last is refused, or this one if that is it. With
    /// another order than that of the queue, a page lost its last parts on a full site, and everybody got some.
    /// A little of the room is for those who have got nothing yet, for one request each, which stays.
    pub(crate) fn queue_up(&self, client: IpAddr, share: usize, room: usize, size: usize) -> Option<Come> {
        let mut table = self.lock();
        table.visits.come(client);
        if table.visits.has_begun(client) { table.slots.wants_more(); }
        if let Some(slot) = self.slot(&mut table, client, share) { return Some(Come::Slot(slot)); }
        let turn = table.visits.counts_from(client, CAME, BEGUN);
        // One slot in so many is for whoever has nothing yet, who comes after all others. So there is room to wait for it.
        let is_first = table.is_new(client) && table.first + size <= room / FOR_NEWCOMERS;
        let own = (!is_first).then(|| table.last_turn(&client, turn, size));
        if !table.make_room(own, room.saturating_sub(size)) {
            table.visits.refuse(client);
            return None;
        }
        let (id, (ours, slot)) = (table.next_id(), oneshot::channel());
        table.wait(client, id, Request::new(turn, share, size, is_first, ours));
        drop(table);
        self.take_back(client, share);
        Some(Come::Waits(Waiting { places: self.clone(), client, id, slot }))
    }
}

impl Table {
    /// When the last request of `client` has its turn, which counts from `turn`, if there is `more` than what waits
    /// already. What takes the room of several counts as so many.
    fn last_turn(&self, client: &IpAddr, turn: Instant, more: usize) -> Instant {
        turn + behind(self.has(Some(*client)) + self.queues.get(client).map_or(0, Queue::size) + more) + self.last(client)
    }

    /// It has got nothing yet, and wants nothing else.
    pub(crate) fn is_new(&self, client: IpAddr) -> bool {
        self.has(Some(client)) == 0 && self.slots.of(&client) == 0 && !self.queues.contains_key(&client) && !self.visits.has_begun(client) && !self.crowd.has(Some(client))
    }

    /// Refuses requests until those that wait take no more than `most`, unless one of them would have to go whose turn
    /// comes before `own`.
    fn make_room(&mut self, own: Option<Instant>, most: usize) -> bool {
        let (mut out, mut last_turn) = (Vec::new(), None);
        while self.waiting > most {
            let Some((client, id, request)) = self.gives_way(own) else {
                // It does not fit without them either, so they stay, and the first of them is the last again.
                for (client, id, request) in out { self.wait(client, id, request); }
                self.last_turn = last_turn.or(self.last_turn);
                return false;
            };
            last_turn = last_turn.or(self.last_turn);
            out.push((client, id, request));
        }
        for (client, ..) in &out { self.visits.refuse(*client); }
        true
    }

    /// Takes the request whose turn comes last, if that is after `own`.
    fn gives_way(&mut self, own: Option<Instant>) -> Option<(IpAddr, u64, Request)> {
        let comes_before = |last: Instant| own.is_some_and(|own| last <= own);
        if self.last_turn.is_some_and(|(last, at)| comes_before(last) && at.elapsed() < REMEMBERED) { return None; }
        let turn = |(client, queue): (&IpAddr, &Queue)| {
            let (id, request) = queue.iter().next_back().filter(|(_, request)| !request.is_first)?;
            Some((self.last_turn(client, request.turn, 0), *client, *id))
        };
        let (last, client, id) = self.queues.iter().filter_map(turn).max()?;
        self.last_turn = Some((last, Instant::now()));
        if comes_before(last) { return None; }
        Some((client, id, self.leave(client, id)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(n: u8) -> IpAddr { IpAddr::from([203, 0, 113, n]) }

    /// There is no slot at all, so everybody waits.
    fn come(places: &Places, n: u8, room: usize, size: usize) -> Option<Waiting> {
        places.queue_up(client(n), usize::MAX, room, size).map(|come| if let Come::Waits(waiting) = come { waiting } else { panic!("a slot") })
    }

    fn refused(waiting: &mut Waiting) -> bool { waiting.slot.try_recv().is_err_and(|err| err == oneshot::error::TryRecvError::Closed) }

    #[tokio::test]
    async fn when_the_room_is_full_whoever_would_come_last_is_refused() {
        let places = Places::default();
        let come = |n: u8, room: usize| come(&places, n, room, 1);
        let mut many: Vec<_> = (0..8).map(|_| come(1, 8).expect("room")).collect();
        assert!(come(1, 8).is_none(), "not for a ninth of its own");
        let mut visitor = come(2, 8).expect("room for a visitor");
        assert!(many[7].slot().await.is_none());
        assert!(!refused(&mut many[6]) && !refused(&mut visitor));
        let more: Vec<_> = (0..3).map(|_| come(2, 8).expect("up to the same number")).collect();
        assert!(refused(&mut many[4]) && !refused(&mut many[3]));
        assert!(come(2, 8).is_none(), "both have 4, and these came first");
        let none = HeaderMap::new();
        let upload = room_for(&Uri::default(), &none, Some(&ReadAhead(64 * 1024)));
        assert_eq!((room_for(&Uri::default(), &none, None), upload), (1, 6));
        assert!(places.queue_up(client(3), usize::MAX, 8, upload).is_none(), "nobody has as much");
        drop((visitor, more));
        assert!(places.queue_up(client(3), usize::MAX, 10, upload).is_some());
        drop(many);
        assert_eq!(places.lock().waiting, 0);
    }

    /// Whoever had most lost its last request to each visitor who had only just come. With an app that was fast, all pages
    /// were begun that way, and of 3,840 none was complete.
    #[tokio::test]
    async fn the_parts_of_a_page_come_before_those_who_come_later() {
        const PARTS: usize = 12;
        let (places, room) = (Places::default(), 16);
        places.lock().visits.begins(client(1));
        places.lock().visits.has_got(client(1));
        let mut others: Vec<_> = (100..116).map(|n| come(&places, n, room, 1).expect("room")).collect();
        let mut parts: Vec<_> = (0..PARTS).map(|_| come(&places, 1, room, 1).expect("room for a part")).collect();
        assert!(come(&places, 200, room, 1).is_none(), "whoever comes last waits for nothing");
        assert!(!parts.iter_mut().any(refused));
        assert_eq!(others.iter_mut().map(refused).collect::<Vec<_>>(), [[false; 4].as_slice(), &[true; PARTS]].concat());
    }

    /// An upload needs the room of several, and of those who have more than one, there are too few.
    #[tokio::test]
    async fn nobody_is_refused_for_a_request_that_does_not_fit_anyway() {
        let places = Places::default();
        let room = 32;
        let mut many: Vec<_> = (0..10).map(|_| come(&places, 1, room, 1).expect("room")).collect();
        let mut others: Vec<_> = (100..122).map(|n| come(&places, n, room, 1).expect("room")).collect();
        assert!(come(&places, 2, room, 6).is_none());
        assert!(!many.iter_mut().chain(&mut others).any(refused));
        assert_eq!(places.lock().waiting, room);
        assert!(come(&places, 2, room, 4).is_some());
        assert_eq!(many.iter_mut().map(refused).collect::<Vec<_>>(), [[false; 6].as_slice(), &[true; 4]].concat());
    }

    fn begun(places: &Places, n: u8) {
        let mut table = places.lock();
        table.visits.begins(client(n));
        table.visits.has_got(client(n));
    }

    /// 24 addresses that had got something filled the room. Whoever came was refused before it could wait for the slot
    /// that is kept for newcomers: one visitor of fifty was served.
    #[tokio::test]
    async fn a_little_room_is_kept_for_those_who_have_nothing_yet() {
        const ROOM: usize = 64;
        let places = Places::default();
        for n in 1..=8 { begun(&places, n); }
        let mut full: Vec<_> = (0..ROOM).map(|n| come(&places, 1 + n as u8 % 8, ROOM, 1).expect("room")).collect();
        let mut new: Vec<_> = (0..4).map(|n| come(&places, 100 + n, ROOM, 1).expect("a little room")).collect();
        assert_eq!(full.iter_mut().filter_map(|one| refused(one).then_some(())).count(), 4);
        assert!(come(&places, 104, ROOM, 1).is_none(), "but no more");
        assert!(come(&places, 100, ROOM, 1).is_none(), "and for one request each");
        begun(&places, 9);
        let _more: Vec<_> = (0..4).map(|_| come(&places, 9, ROOM, 1).expect("earlier than the last of the others")).collect();
        assert!(!new.iter_mut().any(refused), "nobody takes it from them");
        drop((new, full));
        assert_eq!(places.lock().waiting, 4);
    }

    /// Something large would need the room of several who come later, and of one who came before it. So all of them stayed,
    /// but then one of the first passed for the last, and for a moment everybody was refused.
    #[tokio::test]
    async fn what_does_not_fit_costs_nobody_a_place() {
        const ROOM: usize = 32;
        let places = Places::default();
        for n in [1, 3] { begun(&places, n); }
        let _parts: Vec<_> = (0..22).map(|_| come(&places, 1, ROOM, 1).expect("room")).collect();
        let _much: Vec<_> = (0..10).map(|_| come(&places, 2, ROOM, 1).expect("room")).collect();
        assert!(come(&places, 3, ROOM, 20).is_none(), "it does not fit");
        assert!(come(&places, 4, ROOM, 1).is_some(), "for the last of ten");
    }
}

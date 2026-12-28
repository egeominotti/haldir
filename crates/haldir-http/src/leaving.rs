//! Connections that had to make way. The seat is for the next one at once, but the end of the last answer may still
//! be under way to the client.

use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;

use crate::places::{Ending, Place, Places, Taken};

/// So long one may stay, and for so many seats there is one at a time.
const UNDER_WAY: Duration = Duration::from_secs(1);
const SEATS_PER_LEAVING: usize = 8;

#[derive(Clone)]
pub(crate) struct LeavingRoom { places: Places, size: usize }

impl LeavingRoom {
    pub(crate) fn beside(seats: usize) -> Self { Self { places: Places::default(), size: seats / SEATS_PER_LEAVING } }

    /// If there is one too many, the client with most of them loses the one that has been here longest. Strangers
    /// often stay until they have to go, and a visitor would find no room behind them.
    fn enter(&self, client: Option<IpAddr>, ending: Ending) -> Taken {
        let taken = self.places.take(client, ending);
        let mut table = self.places.lock();
        if table.taken.len() > self.size {
            let first = table.taken.iter().max_by_key(|(id, place)| (place.client_has(), std::cmp::Reverse(**id))).map(|(id, _)| *id);
            if let Some(first) = first { table.end(first); }
        }
        drop(table);
        taken
    }

    /// Lets `served` go on until its client has everything, for as long as there is time and room.
    pub(crate) async fn see_off(&self, mut served: Pin<&mut impl Future<Output = ()>>, seat: &Place) {
        let ending = seat.ending();
        let taken = self.enter(seat.client(), ending.clone());
        let time_is_up = async {
            let mut taken = Some(taken);
            loop {
                tokio::time::sleep(UNDER_WAY).await;
                // A request that came at the same moment is answered. There are only as many as may be open.
                if seat.waited().is_some() { ending.end(); }
                taken.take();
            }
        };
        tokio::select! { () = served.as_mut() => {} () = ending.wait() => {} () = time_is_up => {} }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(n: u8) -> Option<IpAddr> { Some(IpAddr::from([203, 0, 113, n])) }

    #[test]
    fn whoever_has_most_loses_its_oldest() {
        let room = LeavingRoom::beside(4 * SEATS_PER_LEAVING);
        let enter = |n: u8| room.enter(client(n), Ending::default());
        let all: Vec<_> = [1, 2, 2, 3].map(enter).into_iter().collect();
        let ended = || all.iter().map(|taken| taken.ending().is_set()).collect::<Vec<_>>();
        assert_eq!(ended(), [false; 4]);
        let fourth = enter(4);
        assert_eq!(ended(), [false, true, false, false]);
        let fifth = enter(5);
        assert_eq!(ended(), [true, true, false, false], "all have one, so the oldest");
        assert!(!fourth.ending().is_set() && !fifth.ending().is_set());
        drop((fourth, fifth));
        assert!(!enter(5).ending().is_set() && ended() == [true, true, false, false]);
    }

    #[test]
    fn without_room_it_ends_at_once() {
        assert!(LeavingRoom::beside(SEATS_PER_LEAVING - 1).enter(client(1), Ending::default()).ending().is_set());
    }

    #[tokio::test]
    async fn a_request_that_came_at_the_same_moment_is_answered() {
        let (seats, room) = (Places::default(), LeavingRoom::beside(100));
        let answered = |seat: &Taken| { let ending = seat.ending().clone(); async move { tokio::time::sleep(UNDER_WAY * 5 / 4).await; !ending.is_set() } };
        for asked in [true, false] {
            let seat = seats.take(client(1), Ending::default());
            if !asked { seat.wait_for_client(); }
            let (work, mut whole) = (answered(&seat), false);
            room.see_off(std::pin::pin!(async { whole = work.await; }), &seat).await;
            assert_eq!((whole, seat.ending().is_set()), (asked, !asked));
        }
        assert!(room.places.lock().taken.is_empty());
    }

    /// Haldir reads on until the client closes too, and some never do. Such connections stayed for ever.
    #[tokio::test]
    async fn after_that_answer_the_client_has_as_much_time_as_others_and_no_more() {
        let (seat, room) = (Places::default().take(client(1), Ending::default()), LeavingRoom::beside(100));
        let answered = async { tokio::time::sleep(UNDER_WAY * 5 / 4).await; seat.wait_for_client(); std::future::pending().await };
        assert!(tokio::time::timeout(UNDER_WAY * 3, room.see_off(std::pin::pin!(answered), &seat)).await.is_ok());
    }
}

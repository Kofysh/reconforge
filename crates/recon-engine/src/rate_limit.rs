//! Limitation du débit des tentatives de connexion.
//!
//! Implémentation volontairement minimale : chaque autorisation se voit
//! attribuer un créneau, et l'appelant attend jusqu'à ce créneau. Le débit
//! moyen ne dépasse donc jamais la valeur configurée, et aucune rafale n'est
//! possible au démarrage — contrairement à un seau à jetons classique, qui
//! accorderait d'emblée un seau plein.
//!
//! Aucune bibliothèque externe n'est nécessaire pour cela.

use std::num::NonZeroU32;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::Instant;

/// Espace les autorisations dans le temps.
#[derive(Debug)]
pub(crate) struct RateLimiter {
    interval: Duration,
    next_slot: Mutex<Option<Instant>>,
}

impl RateLimiter {
    /// Construit un limiteur à `per_second` autorisations par seconde.
    #[must_use]
    pub(crate) fn new(per_second: NonZeroU32) -> Self {
        Self {
            interval: Duration::from_secs(1) / per_second.get(),
            next_slot: Mutex::new(None),
        }
    }

    /// Attend le prochain créneau disponible.
    ///
    /// Le verrou n'est tenu que le temps de réserver le créneau : l'attente
    /// elle-même se fait en dehors, sinon les appelants se bloqueraient
    /// mutuellement et le débit s'effondrerait.
    pub(crate) async fn acquire(&self) {
        let slot = {
            let mut next = self.next_slot.lock().await;
            let now = Instant::now();
            let slot = match *next {
                Some(scheduled) if scheduled > now => scheduled,
                _ => now,
            };
            *next = Some(slot + self.interval);
            slot
        };
        tokio::time::sleep_until(slot).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(per_second: u32) -> RateLimiter {
        RateLimiter::new(NonZeroU32::new(per_second).unwrap())
    }

    /// Dix autorisations à 100 par seconde doivent occuper environ 90 ms :
    /// la première est immédiate, les neuf suivantes espacées de 10 ms.
    #[tokio::test(start_paused = true)]
    async fn acquisitions_are_spread_over_time() {
        let limiter = limiter(100);
        let started = Instant::now();
        for _ in 0..10 {
            limiter.acquire().await;
        }
        assert_eq!(started.elapsed(), Duration::from_millis(90));
    }

    /// La première autorisation ne doit pas attendre.
    #[tokio::test(start_paused = true)]
    async fn the_first_acquisition_is_immediate() {
        let limiter = limiter(10);
        let started = Instant::now();
        limiter.acquire().await;
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    /// Après une période d'inactivité, le limiteur ne doit pas accorder de
    /// rafale de rattrapage : le créneau repart de l'instant présent.
    #[tokio::test(start_paused = true)]
    async fn idleness_does_not_build_up_credit() {
        let limiter = limiter(10);
        limiter.acquire().await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        let resumed = Instant::now();
        limiter.acquire().await;
        limiter.acquire().await;
        assert_eq!(resumed.elapsed(), Duration::from_millis(100));
    }
}
// TODO: add more rate limit tests

//! # Pallet PQC Verify — Ready for Substrate Integration
//!
//! ML-DSA-65 (FIPS 204) signature verification for QXV transactions.
//! Integrates qxv-pqc crate into Substrate runtime.
//!
//! Status: ready code, requires Substrate runtime to compile.

#![cfg_attr(not(feature = "std"), no_std)]

pub use pallet::*;

#[frame_support::pallet]
pub mod pallet {
    use frame_support::pallet_prelude::*;
    use frame_system::pallet_prelude::*;
    use qxv_pqc::{verify, TxPayload, VERIFYING_KEY_BYTES, SIGNATURE_BYTES};

    #[pallet::pallet]
    pub struct Pallet<T>(_);

    #[pallet::config]
    pub trait Config: frame_system::Config {
        type RuntimeEvent: From<Event<Self>> + IsType<<Self as frame_system::Config>::RuntimeEvent>;
    }

    #[pallet::event]
    #[pallet::generate_deposit(pub(super) fn deposit_event)]
    pub enum Event<T: Config> {
        TransactionVerified { from: T::AccountId, to: T::AccountId, amount: u128 },
        VerificationFailed { reason: Vec<u8> },
    }

    #[pallet::error]
    pub enum Error<T> {
        InvalidSignature,
        InvalidVerifyingKey,
        InvalidPayload,
    }

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        /// Verify a QXV transaction with ML-DSA-65 signature.
        #[pallet::call_index(0)]
        #[pallet::weight(Weight::from_parts(100_000, 0))]
        pub fn verify_transaction(
            origin: OriginFor<T>,
            verifying_key: Vec<u8>,
            to: T::AccountId,
            amount: u128,
            nonce: u64,
            deadline: u64,
            signature: Vec<u8>,
        ) -> DispatchResult {
            let who = ensure_signed(origin)?;

            if verifying_key.len() != VERIFYING_KEY_BYTES {
                Self::deposit_event(Event::VerificationFailed {
                    reason: b"invalid vk size".to_vec(),
                });
                return Err(Error::<T>::InvalidVerifyingKey.into());
            }
            if signature.len() != SIGNATURE_BYTES {
                Self::deposit_event(Event::VerificationFailed {
                    reason: b"invalid sig size".to_vec(),
                });
                return Err(Error::<T>::InvalidSignature.into());
            }

            let from_hash = sp_io::hashing::blake2_256(&verifying_key);
            let to_hash = sp_io::hashing::blake2_256(&to.encode());
            let payload = TxPayload {
                chain_id: 1,
                from_vk_hash: from_hash,
                to: to_hash,
                amount,
                nonce,
                deadline,
                body: &[],
            };

            if verify(&verifying_key, &payload.signing_bytes(), &signature) {
                Self::deposit_event(Event::TransactionVerified {
                    from: who,
                    to,
                    amount,
                });
                Ok(())
            } else {
                Self::deposit_event(Event::VerificationFailed {
                    reason: b"signature invalid".to_vec(),
                });
                Err(Error::<T>::InvalidSignature.into())
            }
        }
    }
}

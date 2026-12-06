use super::*;
use std::sync::{Arc, Mutex};

struct StubRepository {
    projection: Option<SessionAuthorityProjection>,
    reads: Arc<Mutex<Vec<String>>>,
}

impl SessionAuthoritySweepRepository for StubRepository {
    async fn authority_projection(
        &self,
        user_ids: &[Uuid],
        agents: &[(Uuid, Uuid)],
    ) -> Result<SessionAuthorityProjection> {
        self.reads
            .lock()
            .unwrap()
            .push(format!("users:{user_ids:?} agents:{agents:?}"));
        self.projection
            .clone()
            .ok_or_else(|| anyhow::anyhow!("authority read failed"))
    }
}

fn service(
    projection: Option<SessionAuthorityProjection>,
) -> (
    SessionAuthoritySweepService<StubRepository>,
    Arc<Mutex<Vec<String>>>,
) {
    let reads = Arc::new(Mutex::new(Vec::new()));
    (
        SessionAuthoritySweepService::new(StubRepository {
            projection,
            reads: Arc::clone(&reads),
        }),
        reads,
    )
}

fn session(
    user_id: Uuid,
    auth_generation: i64,
    device: Option<(Uuid, Option<i64>)>,
) -> SessionAuthoritySnapshot {
    SessionAuthoritySnapshot {
        user_id,
        auth_generation: crate::AuthGeneration::new(auth_generation),
        device_id: device.map(|(device_id, _)| device_id),
        device_epoch: device.and_then(|(_, epoch)| epoch),
    }
}

#[tokio::test]
async fn one_projection_fences_missing_disabled_and_replaced_authorities() {
    use StaleAuthority::*;
    let active = Uuid::from_u128(1);
    let disabled = Uuid::from_u128(2);
    let missing = Uuid::from_u128(3);
    let device = Uuid::from_u128(4);
    let other_device = Uuid::from_u128(5);
    let (service, reads) = service(Some(SessionAuthorityProjection {
        accounts: HashMap::from([
            (
                active,
                AccountAuthState {
                    auth_generation: crate::AuthGeneration::new(7),
                    is_disabled: false,
                },
            ),
            (
                disabled,
                AccountAuthState {
                    auth_generation: crate::AuthGeneration::new(7),
                    is_disabled: true,
                },
            ),
        ]),
        device_epochs: HashMap::from([((active, device), 9), ((active, other_device), 8)]),
    }));
    let sessions = [
        // A later login of the same device published epoch 9.
        session(active, 7, Some((device, Some(8)))),
        // A changed generation wins over a newer local epoch.
        session(active, 6, Some((other_device, Some(9)))),
        session(disabled, 7, None),
        // A missing account is a credential change, not a replaced device.
        session(missing, 7, Some((device, Some(1)))),
        session(active, 7, Some((other_device, Some(8)))),
        // Without an epoch the device is not checked.
        session(active, 7, Some((device, None))),
    ];
    assert_eq!(
        service.stale_sessions(&sessions).await.unwrap(),
        [
            Some(ReplacedDevice),
            Some(Credential),
            Some(Credential),
            Some(Credential),
            None,
            None
        ]
    );
    // Both decisions came from one read of deduplicated keys.
    assert_eq!(
        reads.lock().unwrap().as_slice(),
        [format!(
            "users:{:?} agents:{:?}",
            [active, disabled, missing],
            [(active, device), (active, other_device), (missing, device)]
        )]
    );
}

#[tokio::test]
async fn a_device_without_a_published_epoch_is_replaced() {
    let user = Uuid::from_u128(1);
    let (service, _) = service(Some(SessionAuthorityProjection {
        accounts: HashMap::from([(
            user,
            AccountAuthState {
                auth_generation: crate::AuthGeneration::new(3),
                is_disabled: false,
            },
        )]),
        device_epochs: HashMap::new(),
    }));
    assert_eq!(
        service
            .stale_sessions(&[session(user, 3, Some((Uuid::from_u128(2), Some(1))))])
            .await
            .unwrap(),
        [Some(StaleAuthority::ReplacedDevice)]
    );
}

#[tokio::test]
async fn an_empty_sweep_reads_nothing_and_a_failed_read_decides_nothing() {
    let (service, reads) = service(None);
    assert!(service.stale_sessions(&[]).await.unwrap().is_empty());
    assert!(reads.lock().unwrap().is_empty());
    assert!(service
        .stale_sessions(&[session(Uuid::from_u128(1), 1, None)])
        .await
        .is_err());
    assert_eq!(reads.lock().unwrap().len(), 1);
}

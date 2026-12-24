//! A store for the tests of this crate: it holds stage names, not bytes.

use super::*;
use std::{collections::HashSet, sync::Mutex};

#[derive(Default)]
pub(crate) struct FakeStore {
    pub(crate) full: bool,
    pub(crate) stages: Mutex<HashSet<(Uuid, Uuid)>>,
    /// A stage whose file cannot be removed.
    pub(crate) stuck: Option<(Uuid, Uuid)>,
}

impl UploadStore for FakeStore {
    fn backend(&self) -> &'static str {
        "local"
    }

    fn has_room_for<'a>(&'a self, _size: u64) -> StoreFuture<'a, bool> {
        Box::pin(async { Ok(!self.full) })
    }

    fn stages<'a>(&'a self) -> StageStream<'a> {
        let stages = self.stages.lock().unwrap().clone();
        Box::pin(futures::stream::iter(stages.into_iter().map(Ok)))
    }

    fn put<'a>(
        &'a self,
        _key: &'a str,
        _attempt: &'a str,
        _stream: Box<dyn AsyncRead + Send + Unpin + 'a>,
        _max_size: u64,
    ) -> StoreFuture<'a, StagedUpload> {
        unreachable!("no test writes bytes")
    }

    fn commit<'a>(
        &'a self,
        _key: &'a str,
        _attempt: &'a str,
        _expected_stage_version: Option<&'a str>,
        _expected_size: u64,
        _expected_sha256: &'a [u8; 32],
    ) -> StoreFuture<'a, StoredUpload> {
        unreachable!("no test promotes a stage")
    }

    fn abort<'a>(
        &'a self,
        key: &'a str,
        attempt: &'a str,
        _stage_version: Option<&'a str>,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let stage = (Uuid::parse_str(key)?, Uuid::parse_str(attempt)?);
            anyhow::ensure!(self.stuck != Some(stage), "injected removal failure");
            Ok(self.stages.lock().unwrap().remove(&stage))
        })
    }

    fn get<'a>(
        &'a self,
        _object_key: &'a str,
        _object_version: Option<&'a str>,
    ) -> StoreFuture<'a, Option<StoredUploadReader>> {
        unreachable!("no test reads an object")
    }

    fn delete<'a>(
        &'a self,
        _object_key: &'a str,
        _object_version: Option<&'a str>,
    ) -> StoreFuture<'a, bool> {
        unreachable!("no test deletes an object")
    }

    fn clear<'a>(&'a self) -> StoreFuture<'a, u64> {
        unreachable!("no test clears the store")
    }
}

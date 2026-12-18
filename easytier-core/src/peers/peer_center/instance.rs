use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::{Arc, Weak},
    time::{Duration, Instant},
};

use crossbeam_utils::atomic::AtomicCell;
use futures::Future;
use std::sync::RwLock;
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tracing::Instrument;

use crate::{
    config::PeerId,
    peers::{
        conn::peer_map::PeerMap,
        link_sqm::LinkSqmRegistry,
        peer_rpc::PeerRpcManager,
        route::{RouteCostCalculator, RouteCostCalculatorInterface, mp_weighted_enabled},
    },
    proto::{
        core_peer::peer::Route as CoreRoute,
        peer_rpc::{
            GetGlobalPeerMapRequest, GetGlobalPeerMapResponse, GlobalPeerMap, PeerCenterRpc,
            PeerCenterRpcClientFactory, PeerCenterRpcServer, PeerInfoForGlobalMap,
            ReportPeersRequest, ReportPeersResponse,
        },
        rpc_types::{self, controller::BaseController},
    },
};

use super::{Digest, Error, server::PeerCenterServer};

/// One raw signal sample for a directly-connected egress link, fed to the
/// per-link SQM estimator registry (MP_SQM_PLAN.md §7.2).
#[derive(Clone, Copy, Debug)]
pub struct DirectLinkStat {
    pub peer_id: PeerId,
    /// min pingpong latency across this peer's conns (µs).
    pub latency_us: u64,
    /// cumulative bytes sent to this peer across its conns.
    pub tx_bytes: u64,
}

/// Aggregate per-directly-connected-peer signal samples from a `PeerMap`:
/// min latency + summed egress bytes across that peer's conns.
pub(crate) async fn collect_link_stats(peer_map: &PeerMap) -> Vec<DirectLinkStat> {
    let mut ret = Vec::new();
    for peer in peer_map.list_peers() {
        let Some(conns) = peer_map.list_peer_conns(peer).await else {
            continue;
        };
        let mut min_lat = u64::MAX;
        let mut tx_bytes = 0u64;
        for conn in &conns {
            if let Some(stats) = conn.stats.as_ref() {
                min_lat = min_lat.min(stats.latency_us);
                tx_bytes = tx_bytes.saturating_add(stats.tx_bytes);
            }
        }
        if min_lat != u64::MAX {
            ret.push(DirectLinkStat {
                peer_id: peer,
                latency_us: min_lat,
                tx_bytes,
            });
        }
    }
    ret
}

fn est_bw_changed(last: &HashMap<PeerId, u64>, cur: &HashMap<PeerId, u64>) -> bool {
    if last.len() != cur.len() {
        return true;
    }
    for (peer, &c) in cur {
        let Some(&p) = last.get(peer) else {
            return true;
        };
        if (p == 0) != (c == 0) {
            return true;
        }
        if p > 0 {
            let diff = p.abs_diff(c);
            if diff * 4 >= p {
                return true;
            }
        }
    }
    false
}

#[async_trait::async_trait]
#[auto_impl::auto_impl(&, Arc, Box)]
pub trait PeerCenterPeerManagerTrait: Send + Sync + 'static {
    async fn list_peers(&self) -> PeerInfoForGlobalMap;
    fn my_peer_id(&self) -> PeerId;
    fn network_name(&self) -> String;
    fn get_rpc_mgr(&self) -> Weak<PeerRpcManager>;
    async fn list_routes(&self) -> Vec<CoreRoute>;
    /// Per-link raw signals for the SQM estimator. Default empty so impls that
    /// don't carry live conns (e.g. test doubles) opt out transparently.
    async fn list_link_stats(&self) -> Vec<DirectLinkStat> {
        Vec::new()
    }
}

struct PeerCenterBase {
    peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>,
    my_peer_id: PeerId,
    tasks: Mutex<JoinSet<()>>,
    lock: Arc<Mutex<()>>,
}

struct PeridicJobCtx<T> {
    my_peer_id: PeerId,
    center_peer: AtomicCell<PeerId>,
    job_ctx: T,
}

impl PeerCenterBase {
    pub async fn init(&self) -> Result<(), Error> {
        let Some(rpc_mgr) = self.peer_mgr.get_rpc_mgr().upgrade() else {
            return Err(Error::Shutdown);
        };
        rpc_mgr.rpc_server().registry().register(
            PeerCenterRpcServer::new(PeerCenterServer::new()),
            &self.peer_mgr.network_name(),
        );
        Ok(())
    }

    async fn select_center_peer(peer_mgr: &dyn PeerCenterPeerManagerTrait) -> Option<PeerId> {
        let peers = peer_mgr.list_routes().await;
        if peers.is_empty() {
            return None;
        }
        // find peer with alphabetical smallest id.
        let mut min_peer = peer_mgr.my_peer_id();
        for peer in peers
            .iter()
            .filter(|r| r.feature_flag.map(|r| !r.is_public_server).unwrap_or(true))
        {
            let peer_id = peer.peer_id;
            if peer_id < min_peer {
                min_peer = peer_id;
            }
        }
        Some(min_peer)
    }

    async fn init_periodic_job<
        T: Send + Sync + 'static + Clone,
        Fut: Future<Output = Result<u32, rpc_types::error::Error>> + Send + 'static,
    >(
        &self,
        job_ctx: T,
        job_fn: impl Fn(
            Box<dyn PeerCenterRpc<Controller = BaseController> + Send>,
            Arc<PeridicJobCtx<T>>,
        ) -> Fut
        + Send
        + Sync
        + 'static,
    ) {
        let my_peer_id = self.my_peer_id;
        let peer_mgr = self.peer_mgr.clone();
        let lock = self.lock.clone();
        self.tasks.lock().await.spawn(
            async move {
                let ctx = Arc::new(PeridicJobCtx {
                    my_peer_id,
                    center_peer: AtomicCell::new(PeerId::default()),
                    job_ctx,
                });
                loop {
                    let Some(center_peer) = Self::select_center_peer(&peer_mgr).await else {
                        tracing::trace!("no center peer found, sleep 1 second");
                        crate::foundation::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    };
                    let Some(rpc_mgr) = peer_mgr.get_rpc_mgr().upgrade() else {
                        tracing::error!("rpc manager is shutdown, exit periodic job");
                        return;
                    };

                    ctx.center_peer.store(center_peer);
                    tracing::trace!(?center_peer, "run periodic job");
                    let _g = lock.lock().await;
                    let stub = rpc_mgr
                        .rpc_client()
                        .scoped_client::<PeerCenterRpcClientFactory<BaseController>>(
                            my_peer_id,
                            center_peer,
                            peer_mgr.network_name(),
                        );
                    let ret = job_fn(stub, ctx.clone()).await;
                    drop(_g);

                    let Ok(sleep_time_ms) = ret else {
                        tracing::error!("periodic job to center server rpc failed: {:?}", ret);
                        crate::foundation::time::sleep(Duration::from_secs(3)).await;
                        continue;
                    };

                    if sleep_time_ms > 0 {
                        crate::foundation::time::sleep(Duration::from_millis(sleep_time_ms as u64))
                            .await;
                    }
                }
            }
            .instrument(tracing::info_span!("periodic_job", ?my_peer_id)),
        );
    }

    pub fn new(peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>) -> Self {
        let my_peer_id = peer_mgr.my_peer_id();
        PeerCenterBase {
            peer_mgr,
            my_peer_id,
            tasks: Mutex::new(JoinSet::new()),
            lock: Arc::new(Mutex::new(())),
        }
    }

    async fn stop(&self) {
        let mut tasks = self.tasks.lock().await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

#[derive(Clone)]
pub struct PeerCenterInstanceService {
    global_peer_map: Arc<RwLock<GlobalPeerMap>>,
    global_peer_map_digest: Arc<AtomicCell<Digest>>,
}

#[async_trait::async_trait]
impl PeerCenterRpc for PeerCenterInstanceService {
    type Controller = BaseController;

    async fn get_global_peer_map(
        &self,
        _: BaseController,
        _: GetGlobalPeerMapRequest,
    ) -> Result<GetGlobalPeerMapResponse, rpc_types::error::Error> {
        let global_peer_map = self.global_peer_map.read().unwrap();
        Ok(GetGlobalPeerMapResponse {
            global_peer_map: global_peer_map.map.clone(),
            digest: Some(self.global_peer_map_digest.load()),
        })
    }

    async fn report_peers(
        &self,
        _: BaseController,
        _req: ReportPeersRequest,
    ) -> Result<ReportPeersResponse, rpc_types::error::Error> {
        Err(anyhow::anyhow!("not implemented").into())
    }
}

pub struct PeerCenterInstance {
    peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>,

    client: Arc<PeerCenterBase>,
    global_peer_map: Arc<RwLock<GlobalPeerMap>>,
    global_peer_map_digest: Arc<AtomicCell<Digest>>,
    global_peer_map_update_time: Arc<AtomicCell<Instant>>,
    link_sqm: Arc<LinkSqmRegistry>,
}

impl PeerCenterInstance {
    pub fn new(peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>) -> Self {
        PeerCenterInstance {
            peer_mgr: peer_mgr.clone(),
            client: Arc::new(PeerCenterBase::new(peer_mgr.clone())),
            global_peer_map: Arc::new(RwLock::new(GlobalPeerMap::default())),
            global_peer_map_digest: Arc::new(AtomicCell::new(Digest::default())),
            global_peer_map_update_time: Arc::new(AtomicCell::new(Instant::now())),
            link_sqm: Arc::new(LinkSqmRegistry::new()),
        }
    }

    pub fn global_peer_map_snapshot(&self) -> GetGlobalPeerMapResponse {
        GetGlobalPeerMapResponse {
            global_peer_map: self.global_peer_map.read().unwrap().map.clone(),
            digest: Some(self.global_peer_map_digest.load()),
        }
    }

    pub async fn init(&self) {
        self.client.init().await.unwrap();
        self.init_get_global_info_job().await;
        self.init_report_peers_job().await;
        self.init_sqm_estimator_job().await;
    }

    async fn init_sqm_estimator_job(&self) {
        let peer_mgr = self.peer_mgr.clone();
        let link_sqm = self.link_sqm.clone();
        let my_peer_id = self.client.my_peer_id;

        self.client.tasks.lock().await.spawn(
            async move {
                let mut last = Instant::now();
                let mut tick_n: u64 = 0;
                loop {
                    crate::foundation::time::sleep(Duration::from_millis(500)).await;
                    let now = Instant::now();
                    let dt_us = now
                        .duration_since(last)
                        .as_micros()
                        .min(u64::MAX as u128) as u64;
                    last = now;
                    let stats = peer_mgr.list_link_stats().await;
                    let live: HashSet<PeerId> = stats.iter().map(|s| s.peer_id).collect();
                    for s in &stats {
                        link_sqm.observe(s.peer_id, s.latency_us, s.tx_bytes, dt_us);
                    }
                    link_sqm.retain(&live);
                    tick_n = tick_n.wrapping_add(1);
                    if tick_n % 20 == 0 && !stats.is_empty() {
                        for s in &stats {
                            tracing::debug!(
                                peer_id = s.peer_id,
                                latency_us = s.latency_us,
                                tx_bytes = s.tx_bytes,
                                est_bw_bps = ?link_sqm.est_bw_bps(s.peer_id),
                                "link sqm estimate"
                            );
                        }
                    }
                }
            }
            .instrument(tracing::info_span!("sqm_estimator_job", ?my_peer_id)),
        );
    }

    pub async fn stop(&self) {
        self.client.stop().await;
    }

    async fn init_get_global_info_job(&self) {
        struct Ctx {
            global_peer_map: Arc<RwLock<GlobalPeerMap>>,
            global_peer_map_digest: Arc<AtomicCell<Digest>>,
            global_peer_map_update_time: Arc<AtomicCell<Instant>>,
        }

        let ctx = Arc::new(Ctx {
            global_peer_map: self.global_peer_map.clone(),
            global_peer_map_digest: self.global_peer_map_digest.clone(),
            global_peer_map_update_time: self.global_peer_map_update_time.clone(),
        });

        self.client
            .init_periodic_job(ctx, |client, ctx| async move {
                if ctx
                    .job_ctx
                    .global_peer_map_update_time
                    .load()
                    .elapsed()
                    .as_secs()
                    > 120
                {
                    ctx.job_ctx.global_peer_map_digest.store(Digest::default());
                }

                let ret = client
                    .get_global_peer_map(
                        BaseController::default(),
                        GetGlobalPeerMapRequest {
                            digest: ctx.job_ctx.global_peer_map_digest.load(),
                        },
                    )
                    .await;

                let Ok(resp) = ret else {
                    tracing::error!(
                        "get global info from center server got error result: {:?}",
                        ret
                    );
                    return Ok(10000);
                };

                if resp == GetGlobalPeerMapResponse::default() {
                    // digest match, no need to update
                    return Ok(15000);
                }

                tracing::info!(
                    "get global info from center server: {:?}, digest: {:?}",
                    resp.global_peer_map,
                    resp.digest
                );

                *ctx.job_ctx.global_peer_map.write().unwrap() = GlobalPeerMap {
                    map: resp.global_peer_map,
                };
                ctx.job_ctx
                    .global_peer_map_digest
                    .store(resp.digest.unwrap_or_default());
                ctx.job_ctx
                    .global_peer_map_update_time
                    .store(Instant::now());

                Ok(15000)
            })
            .await;
    }

    async fn init_report_peers_job(&self) {
        struct Ctx {
            peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>,
            link_sqm: Arc<LinkSqmRegistry>,
            last_report_peers: Mutex<BTreeSet<PeerId>>,
            last_bw: Mutex<HashMap<PeerId, u64>>,

            last_center_peer: AtomicCell<PeerId>,
            last_report_time: AtomicCell<Instant>,
        }
        let ctx = Arc::new(Ctx {
            peer_mgr: self.peer_mgr.clone(),
            link_sqm: self.link_sqm.clone(),
            last_report_peers: Mutex::new(BTreeSet::new()),
            last_bw: Mutex::new(HashMap::new()),
            last_center_peer: AtomicCell::new(PeerId::default()),
            last_report_time: AtomicCell::new(Instant::now()),
        });

        self.client
            .init_periodic_job(ctx, |client, ctx| async move {
                let my_node_id = ctx.my_peer_id;
                let mut peers = ctx.job_ctx.peer_mgr.list_peers().await;
                let mut cur_bw = HashMap::new();
                for (peer_id, info) in peers.direct_peers.iter_mut() {
                    info.est_bw_bps = ctx.job_ctx.link_sqm.est_bw_bps(*peer_id);
                    cur_bw.insert(*peer_id, info.est_bw_bps.unwrap_or(0));
                }
                let peer_list = peers.direct_peers.keys().copied().collect();
                let job_ctx = &ctx.job_ctx;
                let bw_stale = if mp_weighted_enabled() {
                    est_bw_changed(&*job_ctx.last_bw.lock().await, &cur_bw)
                } else {
                    false
                };

                // only report when:
                // 1. center peer changed
                // 2. last report time is more than 60 seconds
                // 3. peers changed
                // 4. est_bw drifted materially (MP mode)
                if !bw_stale
                    && ctx.center_peer.load() == ctx.job_ctx.last_center_peer.load()
                    && job_ctx.last_report_time.load().elapsed().as_secs() < 60
                    && *job_ctx.last_report_peers.lock().await == peer_list
                {
                    return Ok(5000);
                }

                let ret = client
                    .report_peers(
                        BaseController::default(),
                        ReportPeersRequest {
                            my_peer_id: my_node_id,
                            peer_infos: Some(peers),
                        },
                    )
                    .await;

                if ret.is_ok() {
                    ctx.job_ctx.last_center_peer.store(ctx.center_peer.load());
                    *ctx.job_ctx.last_report_peers.lock().await = peer_list;
                    *ctx.job_ctx.last_bw.lock().await = cur_bw;
                    ctx.job_ctx.last_report_time.store(Instant::now());
                } else {
                    tracing::error!("report peers to center server got error result: {:?}", ret);
                }

                Ok(5000)
            })
            .await;
    }

    pub fn get_rpc_service(&self) -> PeerCenterInstanceService {
        PeerCenterInstanceService {
            global_peer_map: self.global_peer_map.clone(),
            global_peer_map_digest: self.global_peer_map_digest.clone(),
        }
    }

    pub fn get_cost_calculator(&self) -> RouteCostCalculator {
        struct RouteCostCalculatorImpl {
            my_peer_id: PeerId,
            global_peer_map: Arc<RwLock<GlobalPeerMap>>,

            global_peer_map_clone: GlobalPeerMap,

            link_sqm: Arc<LinkSqmRegistry>,

            last_update_time: AtomicCell<Instant>,
            global_peer_map_update_time: Arc<AtomicCell<Instant>>,
        }

        impl RouteCostCalculatorImpl {
            fn directed_cost(&self, src: PeerId, dst: PeerId) -> Option<i32> {
                self.global_peer_map_clone
                    .map
                    .get(&src)
                    .and_then(|src_peer_info| src_peer_info.direct_peers.get(&dst))
                    .map(|info| info.latency_ms)
            }
        }

        impl RouteCostCalculatorInterface for RouteCostCalculatorImpl {
            fn calculate_cost(&self, src: PeerId, dst: PeerId) -> i32 {
                if let Some(cost) = self.directed_cost(src, dst) {
                    return cost;
                }
                self.directed_cost(dst, src).unwrap_or(500)
            }

            fn directed_bandwidth_bps(&self, src: PeerId, dst: PeerId) -> Option<u64> {
                if src == self.my_peer_id {
                    if let Some(bw) = self.link_sqm.est_bw_bps(dst) {
                        return Some(bw);
                    }
                }
                self.global_peer_map_clone
                    .map
                    .get(&src)
                    .and_then(|src_peer_info| src_peer_info.direct_peers.get(&dst))
                    .and_then(|info| info.est_bw_bps)
            }

            fn begin_update(&mut self) {
                let global_peer_map = self.global_peer_map.read().unwrap();
                self.global_peer_map_clone = global_peer_map.clone();
            }

            fn end_update(&mut self) {
                self.last_update_time
                    .store(self.global_peer_map_update_time.load());
            }

            fn need_update(&self) -> bool {
                self.last_update_time.load() < self.global_peer_map_update_time.load()
            }
        }

        Box::new(RouteCostCalculatorImpl {
            my_peer_id: self.peer_mgr.my_peer_id(),
            global_peer_map: self.global_peer_map.clone(),
            global_peer_map_clone: GlobalPeerMap::default(),
            link_sqm: self.link_sqm.clone(),
            last_update_time: AtomicCell::new(
                self.global_peer_map_update_time.load() - Duration::from_secs(1),
            ),
            global_peer_map_update_time: self.global_peer_map_update_time.clone(),
        })
    }
}

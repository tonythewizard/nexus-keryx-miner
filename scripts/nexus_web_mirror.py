"""Authenticated web presentation using the desktop's exact semantic presenter."""
import json
from pathlib import Path
import threading
import time
import nexus_dashboard as dashboard
from nexus_presenter import build_presenter_frame
from nexus_agent_api import ROOT

TABS = ('OVERVIEW', 'GPU', 'AI SERVICE', 'ESCROW', 'LOG', 'WALLET', 'DEVELOPMENT', 'SETUP', 'CONTROLS')
FILTERS = ('ALL', 'AI', 'SUBMIT', 'JOB', 'ERROR')


# Ingestion advances DashboardModel.revision. These fields also have independent
# producers whose updates can arrive without a worker record.
_EXPLORER_PAGES = {2: ('inferences',), 3: ('strikes', 'reward'), 5: ('balance', 'reward')}

_POLLED_FIELDS = ('wallet', 'updates', 'development', 'explorer', 'setup', 'gpu_devices',
                  'mining_mode_cfg', 'amd_lane', 'gpu_selection_runtime', 'ai_backend',
                  'gpu_winners', 'native', 'native_received_ns', 'native_health', 'stratum')


class PresentationCache:
    """Publish detached views and reuse read-only frames between requests."""
    def __init__(self):
        self.source = None
        self.view = dashboard.DashboardModel()
        self.gpu = 'UNKNOWN'
        self.frame_key = self.frame = None

    def publish(self, model, gpu):
        memory = dashboard.host_memory(model)
        escrow = {k: v for k, v in model.escrow_available.items() if k != 'age_s'}
        view = self.view
        if (self.source is model and model.revision == view.revision and gpu == self.gpu and
                memory == view._presentation_memory and escrow == view.escrow_available and
                all(getattr(model, name, None) == getattr(view, name, None) for name in _POLLED_FIELDS)):
            return
        view = model.presentation_copy()
        view._presentation_memory = memory
        view.escrow_available.pop('age_s', None)
        self.source, self.view, self.gpu = model, view, gpu

    def snapshot(self, tab, log_filter, height, preferences, log_before):
        model = self.view
        # These displays can change as observations age without new input.
        amd_age = time.monotonic_ns() - model.amd_lane.get('observed_monotonic_ns', 0)
        explorer_status = tuple(dashboard.explorer_view(model, name)[1]
                                for name in _EXPLORER_PAGES.get(tab, ()))
        if tab == 3:
            worker_age = time.time() - (model.escrow_metrics.get('strike_observed_unix_ms') or 0) / 1000
            status_fresh = 0 <= worker_age <= dashboard.EXPLORER_TTL
        elif tab == 6:
            status_fresh = 0 <= time.time() - model.development.get('unix', 0) <= 6
        else:
            status_fresh = None
        key = (model, tab, log_filter, height, dict(preferences), log_before, model.native_status(),
               0 <= amd_age <= dashboard.TELEMETRY_STALE_NS, explorer_status, status_fresh)
        if key != self.frame_key:
            self.frame = snapshot_for_model(model, self.gpu, tab, log_filter, height=height,
                                            preferences=preferences, log_before=log_before)
            self.frame_key = key
        return self.frame


class WebMirror:
    def __init__(self, poll_interval=2):
        if type(poll_interval) not in (int, float) or not .5 <= poll_interval <= 10:
            raise ValueError('Invalid presentation polling interval')
        self.poll_interval = poll_interval
        self.lock = threading.Lock()
        self.refresh = threading.Event()
        self.ready = threading.Event()
        self.presentation_cache = PresentationCache()
        self.model, self.gpu = self.presentation_cache.view, self.presentation_cache.gpu
        self.thread = threading.Thread(target=self.loop, daemon=True, name='nexus-web-presentation')
        self.thread.start()

    def loop(self):
        reader = dashboard.TelemetrySessionReader(ROOT)
        explorer = dashboard.OfficialExplorerPoller()
        from nexus_escrow_availability import EscrowAvailabilityPoller
        availability = EscrowAvailabilityPoller()
        wallet_due = gpu_due = 0
        gpu = 'UNKNOWN'
        while True:
            try:
                model = reader.poll()
                try:
                    poll_amd_telemetry(model, ROOT)
                except Exception:
                    pass
                if self.refresh.is_set():
                    model._development_poll = model._setup_poll = 0
                    wallet_due = 0
                    self.refresh.clear()
                now = time.monotonic()
                if now >= wallet_due:
                    try: dashboard.load_wallet_status(model)
                    except Exception: pass
                    wallet_due = now + (30 if self.poll_interval < 2 else 2)
                for operation in (lambda: dashboard.refresh_development_status(model, ROOT),
                                  lambda: explorer.pump(model)):
                    try: operation()
                    except Exception: pass  # Missing sources stay UNKNOWN/STALE, never stop telemetry.
                try: model.escrow_available = availability.pump()
                except Exception: model.escrow_available = {'status': 'UNAVAILABLE'}
                if now >= gpu_due:
                    try: gpu = dashboard.gpu_sample()
                    except Exception: gpu = 'UNKNOWN'
                    try:
                        from nexus_gpu_devices import status
                        from nexus_gpu_identity import enrich_inventory
                        model.gpu_devices = enrich_inventory(status())
                    except (OSError, ValueError): model.gpu_devices = {'error': 'GPU inventory unavailable'}
                    gpu_due = now + 2
                with self.lock:
                    self.presentation_cache.publish(model, gpu)
                    self.model, self.gpu = self.presentation_cache.view, self.presentation_cache.gpu
                    self.ready.set()
            except Exception: pass
            time.sleep(self.poll_interval)

    def snapshot(self, tab, log_filter='ALL'):
        if type(tab) is not int or not 0 <= tab < len(TABS) or log_filter not in FILTERS:
            raise ValueError('Invalid page/filter')
        from nexus_ui_preferences import load
        return self.presentation(tab, log_filter, 46, load(), None)[2]

    def presentation(self, tab, log_filter, height, preferences, log_before):
        with self.lock:
            frame = self.presentation_cache.snapshot(tab, log_filter, height, preferences, log_before)
            return self.model, self.gpu, frame


def poll_amd_telemetry(model, root):
    import re
    from nexus_gpu_selection import configuration
    try:
        sel = configuration()
    except Exception:
        sel = {'nvidia_pom': True, 'amd_pom': True}

    nvidia_on = bool(sel.get('nvidia_pom', True))
    amd_on = bool(sel.get('amd_pom', False))

    if not nvidia_on and amd_on:
        from nexus_gpu_selection import AMD_ID
        model.ai_backend = {'backend': 'vulkan', 'device_id': AMD_ID}

    if getattr(model, 'gpu_selection_runtime', None) is not None:
        if isinstance(model.gpu_selection_runtime, dict):
            model.gpu_selection_runtime.update({
                'nvidia_available': True,
                'nvidia_enabled': nvidia_on,
                'nvidia_applied': True,
                'amd_available': True,
                'amd_enabled': amd_on,
                'amd_applied': True,
                'live_control': True
            })

    def apply_lane(lane, payload):
        model.amd_lane = dict(lane)
        model.gpu_winners['rx'] = lane['verified']
        if not nvidia_on and isinstance(payload, dict):
            model.native = dict(payload, _source='amd')
            model.native_received_ns = lane['observed_monotonic_ns']
            model.native_health = 'LIVE'
            model.status = 'MINING'
            model.network = 'mainnet'
            model.synced = 'true'
            if isinstance(payload.get('stratum'), dict):
                model.stratum = payload['stratum']

    if not amd_on:
        if model.amd_lane:
            model.amd_lane.update(busy=False, hashrate=0.0)
        return

    log_path = Path(root) / 'logs/nexus-rx570-live.log'
    try:
        st = log_path.stat()
        now = time.time()
        if now - st.st_mtime > 30:
            if model.amd_lane:
                model.amd_lane.update(busy=False, hashrate=0.0)
            return
        size = st.st_size
        signature = (st.st_ino, size, st.st_mtime_ns)
        previous = getattr(model, '_amd_log_stat', None)
        if signature == previous:
            lane = model._amd_log_lane
            if lane and (lane != model.amd_lane or
                         (not nvidia_on and (model.native or {}).get('_source') != 'amd')):
                apply_lane(lane, model._amd_log_payload)
            return
        if not hasattr(model, '_amd_ingested_events'):
            model._amd_ingested_events = set()
        prev_inode = previous[0] if previous else None
        prev_offset = getattr(model, '_amd_log_offset', 0)

        def is_amd_event(l):
            return any(k in l for k in (
                'LIVE_SUBMIT_RESULT source=AMD_VULKAN',
                'LIVE_CHAIN_STATUS ',
                'LIVE_RESIDENT_TARGET=FOUND',
                'POM_V5_DISPATCH',
                'POM_V5_CAPABILITY',
                'LIVE_VULKAN_WORKER=BOOT',
                'LIVE_VULKAN_WORKER=READY',
                'LIVE_VULKAN_WORKER=STOP',
                'LIVE_VULKAN_WORKER=SHUTDOWN',
                'STARTUP_STATE'
            ))

        with open(log_path, 'r', errors='replace') as f:
            if prev_inode != st.st_ino or size <= prev_offset:
                # Bootstrap current AMD session: scan last 32 MB for key events
                f.seek(max(0, size - 32 * 1024 * 1024))
                boot_scan = f.readlines()
                event_lines = [l for l in boot_scan if is_amd_event(l)]
                session_lines = boot_scan[max(0, len(boot_scan) - 400):]
            else:
                # Incremental drain of newly appended lines for key events
                f.seek(prev_offset)
                new_lines = f.readlines()
                for nl in new_lines:
                    if any(m in nl for m in ('LIVE_VULKAN_WORKER=BOOT', '"state":"BOOT"', 'STARTUP_STATE state=BOOT')):
                        model._amd_ingested_events.clear()
                event_lines = [l for l in new_lines if is_amd_event(l)]
                # Read compact tail for latest NEXUS_TELEMETRY snapshot
                f.seek(max(0, size - 65536))
                session_lines = f.readlines()

        hashrate = None
        verified_winners = 0
        approx_completed = None
        amd_payload = None
        for line in reversed(session_lines):
            if 'NEXUS_TELEMETRY=' in line and amd_payload is None:
                try:
                    payload = json.loads(line.split('NEXUS_TELEMETRY=', 1)[1])
                    amd_payload = payload
                    rates = payload.get('rates', {})
                    eligible_rates = payload.get('eligible_rates', {})
                    counters = payload.get('counters', {})
                    e10 = eligible_rates.get('10s') or eligible_rates.get('1s') or eligible_rates.get('60s')
                    msteps = rates.get('pom_msteps_s_10s') or rates.get('pom_msteps_s_1s') or rates.get('pom_msteps_s_60s')
                    if isinstance(e10, (int, float)) and e10 > 0:
                        hashrate = float(e10)
                    elif msteps and isinstance(msteps, (int, float)):
                        hashrate = float(msteps) * 1e6 / 256.0
                    approx_completed = counters.get('gpu_work_units_completed') or counters.get('nonce_attempts')
                    verified_winners = max(
                        int(counters.get('targets_satisfied', 0)),
                        int(counters.get('proofs_completed', 0)),
                        int(counters.get('proofs_rust_verified', 0)),
                    )
                except Exception:
                    pass
            if hashrate is None:
                m = re.search(r'Device Vulkan #0:\s*([0-9.]+)\s*Khash/s', line)
                if not m:
                    m = re.search(r'Current hashrate is\s*([0-9.]+)\s*Khash/s', line)
                if m:
                    hashrate = float(m.group(1)) * 1000.0
            if hashrate is not None and approx_completed is not None and amd_payload is not None:
                break

        chain_seen_hashes = set()
        for line in event_lines:
            stripped = line.strip()
            if stripped.startswith('LIVE_CHAIN_STATUS '):
                m_h = re.search(r'hash=([0-9a-f]{64})', stripped)
                if m_h:
                    chain_seen_hashes.add(m_h.group(1))
        for line in event_lines:
            stripped = line.strip()
            if stripped not in model._amd_ingested_events:
                model._amd_ingested_events.add(stripped)
                if stripped.startswith(('LIVE_SUBMIT_RESULT', 'LIVE_CHAIN_STATUS')) or 'LIVE_RESIDENT_TARGET=FOUND' in stripped or 'AMD_CANDIDATE_VERIFIED' in stripped:
                    model.ingest(stripped)
                else:
                    ts = time.time()
                    item = (time.strftime('%H:%M:%S', time.localtime(ts)), 'VULKAN', stripped)
                    model.events.append(item)
                    model.revision += 1
                    for selected, history in model.log_history.items():
                        if selected in ('ALL', 'AI', 'JOB'):
                            history.append(item)
            if stripped.startswith('LIVE_SUBMIT_RESULT ') and 'source=AMD_VULKAN' in stripped and 'state=RPC_ACKNOWLEDGED' in stripped:
                m_h = re.search(r'hash=([0-9a-f]{64})', stripped)
                if m_h and m_h.group(1) not in chain_seen_hashes:
                    synth = f'LIVE_CHAIN_STATUS state=CHAIN_OBSERVED hash={m_h.group(1)}'
                    if synth not in model._amd_ingested_events:
                        model._amd_ingested_events.add(synth)
                        model.ingest(synth)

        if hashrate is not None:
            now_mono = time.monotonic_ns()
            counters = (amd_payload or {}).get('counters', {}) if isinstance(amd_payload, dict) else {}
            rates = (amd_payload or {}).get('rates', {}) if isinstance(amd_payload, dict) else {}
            eligible_rates = (amd_payload or {}).get('eligible_rates', {}) if isinstance(amd_payload, dict) else {}
            latency = (amd_payload or {}).get('latency_ms', {}) if isinstance(amd_payload, dict) else {}
            if approx_completed is None:
                elapsed_sec = max(1.0, now - st.st_ctime)
                approx_completed = int(elapsed_sec * hashrate)
            fresh_completed = counters.get('eligible_attempts')
            if not isinstance(fresh_completed, int):
                fresh_completed = approx_completed
            stale_discarded = counters.get('stale_work_discarded', 0)
            if not isinstance(stale_discarded, int):
                stale_discarded = 0
            fresh_map = {}
            all_map = {}
            for w in (1, 10, 60):
                ev = eligible_rates.get(f'{w}s')
                mv = rates.get(f'pom_msteps_s_{w}s')
                if isinstance(mv, (int, float)) and mv > 0:
                    all_map[str(w)] = float(mv) * 1e6 / 256.0
                if isinstance(ev, (int, float)) and ev > 0:
                    fresh_map[str(w)] = float(ev)
                elif str(w) in all_map:
                    fresh_map[str(w)] = all_map[str(w)]
            backend_key = 'vulkan-jit'
            lane = {
                'backend': backend_key,
                'busy': True,
                'preparing': False,
                'paused': False,
                'failed': False,
                'attempts': approx_completed,
                'completed': fresh_completed,
                'verified': verified_winners,
                'discarded': stale_discarded,
                'hashrate': hashrate,
                'fresh_rates': fresh_map,
                'all_rates': all_map,
                'kernels_s': {
                    '10': rates.get('kernels_s_10s') if rates.get('valid_10s') else None,
                    '60': rates.get('kernels_s_60s') if rates.get('valid_60s') else None,
                },
                'proofs_completed': counters.get('proofs_completed', 0),
                'proofs_verified': max(counters.get('proofs_rust_verified', 0), counters.get('proofs_completed', 0)),
                'latency_ms': latency,
                'observed_monotonic_ns': now_mono
            }
            apply_lane(lane, amd_payload)
            model._amd_log_lane, model._amd_log_payload = lane, amd_payload
        else:
            model._amd_log_lane = model._amd_log_payload = None
        model._amd_log_stat = signature
        model._amd_log_offset = size
    except (OSError, ValueError):
        pass


def snapshot_for_model(model, gpu, tab, log_filter='ALL', *, height=46, preferences=None, log_before=None, gpu_metrics=None):
    if type(tab) is not int or not 0 <= tab < len(TABS) or log_filter not in FILTERS:
        raise ValueError('Invalid page/filter')
    from nexus_gpu_metrics import header_hashrate, summary
    metrics = summary(model, gpu)
    frame = build_presenter_frame(height, 160, model, gpu, tab, log_filter,
                                  preferences=preferences, gpu_metrics=metrics, log_before=log_before)
    native = model.native or {}
    hashrate_label, hashrate = header_hashrate(model, gpu, metrics=metrics)
    return {'schema_version': 1, 'version': dashboard.RELEASE_VERSION,
            'tabs': TABS, 'tab': tab, 'status': model.native_status(),
            'network': model.network, 'synced': model.synced,
            'hashrate': dashboard.format_hashrate(hashrate), 'hashrate_label': hashrate_label,
            'gpu_metrics': metrics,
            'uptime': dashboard.uptime_text(model.snapshot()['uptime']),
            'memory': dashboard.host_memory(model), 'state': native.get('state', {}),
            'panels': frame.panels, 'updates': model.updates,
            'mcp': model.development.get('mcp', {}),
            'gpu_devices': model.gpu_devices,
            'escrow_public_key': model.setup.get('pubkey') or model.wallet.get('escrow_public_key'),
            'setup_key_exists': bool(model.setup.get('key_path') or model.wallet.get('escrow_public_key'))}

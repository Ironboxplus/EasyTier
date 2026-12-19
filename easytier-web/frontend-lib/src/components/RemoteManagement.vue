<script setup lang="ts">
import { Button, ConfirmDialog, ConfirmPopup, Divider, IftaLabel, Menu, Message, Select, Tag, Toast, useConfirm, useToast, type VirtualScrollerLazyEvent } from 'primevue';
import { computed, onMounted, onUnmounted, Ref, ref, watch } from 'vue';
import { useI18n } from 'vue-i18n';
import * as Api from '../modules/api';
import * as Utils from '../modules/utils';
import * as NetworkTypes from '../types/network';
import { type MenuItem } from 'primevue/menuitem';
import { buildHotPatch, mpPatch, planConfigChange } from '../modules/mpPatch';
import type { LiveChange } from './MpLiveSettings.vue';
import {
    applyCongestionModelToMpConfig,
    DEFAULT_MP_CONFIG,
    normalizeMpConfig,
    removePathPolicy,
    upsertPathPolicy,
    type CongestionModel,
    type MpConfig,
    type MpPolicyAction,
    type MpPolicyMatch,
} from '../types/mpConfig';

const { t } = useI18n()

const props = defineProps<{
    api: Api.RemoteClient;
    newConfigGenerator?: () => NetworkTypes.NetworkConfig;
    pauseAutoRefresh?: boolean;
}>();

const instanceId = defineModel('instanceId', {
    type: String as () => string | undefined,
    required: false,
})

const emits = defineEmits(['update']);

const toast = useToast();

const configFile = ref();

const curNetworkInfo = ref<NetworkTypes.NetworkInstance | null>(null);
const MAX_CONSECUTIVE_REFRESH_FAILURES = 3;
const isInfoStale = ref(false);
const staleErrorMsg = ref('');
const consecutiveRefreshFailures = ref(0);
const lastRefreshAt = ref<number | undefined>(undefined);

const resetStaleState = () => {
    isInfoStale.value = false;
    staleErrorMsg.value = '';
    consecutiveRefreshFailures.value = 0;
};

const hasValidSnapshotFor = (selected: string): boolean => {
    return (
        curNetworkInfo.value?.instance_id === selected &&
        Boolean(curNetworkInfo.value?.detail) &&
        (curNetworkInfo.value?.error_msg ?? '') === ''
    );
};

const isBackendErrorSnapshot = (
    info: Awaited<ReturnType<Api.RemoteClient['get_network_info']>> | undefined
): boolean => {
    if (!info) return false;
    const errMsg = (info.error_msg ?? '').trim();
    if (!errMsg) return false;
    if (info.running === false) return false;
    const peers = (info as any).peers;
    const hasPeers = Array.isArray(peers) && peers.length > 0;
    const hasNodeInfo = Boolean((info as any).my_node_info);
    return !hasNodeInfo && !hasPeers;
};

const showConfigEditDialog = ref(false);
const isEditingNetwork = ref(false); // Flag to indicate if we're in network editing mode
const currentNetworkConfig = ref<NetworkTypes.NetworkConfig | undefined>(undefined);

const listInstanceIdResponse = ref<Api.ListNetworkInstanceIdResponse | undefined>(undefined);

const isRunning = (instanceId: string) => {
    return (listInstanceIdResponse.value?.running_inst_ids ?? []).map(Utils.UuidToStr).includes(instanceId);
}

const networkMetaCache = ref<Record<string, Api.NetworkMeta>>({});
const loadNetworkMetas = async (instanceIds: string[]) => {
    const missingIds = instanceIds.filter(id => !networkMetaCache.value[id]);

    if (missingIds.length === 0) return;

    try {
        const response = await props.api.get_network_metas(missingIds);
        Object.assign(networkMetaCache.value, response.metas ?? {});
    } catch (e) {
        console.error("Failed to load network metas", e);
    }
};
const onLazyLoadNetworkMetas = async (event: VirtualScrollerLazyEvent) => {
    const instanceIds = instanceList.value
        .slice(event.first, event.last + 1)
        .map(item => item.uuid);
    await loadNetworkMetas(instanceIds);
};
const currentNetworkMeta = computed(() => {
    if (!instanceId.value) {
        return undefined;
    }
    return networkMetaCache.value[instanceId.value];
});
const currentNetworkControl = {
    remoteSave: computed(() => {
        return Api.ConfigFilePermission.isRemoveSaveable(currentNetworkMeta.value?.config_permission ?? 0);
    }),
    editable: computed(() => {
        return Api.ConfigFilePermission.isEditable(currentNetworkMeta.value?.config_permission ?? 0);
    }),
    deletable: computed(() => {
        return Api.ConfigFilePermission.isDeletable(currentNetworkMeta.value?.config_permission ?? 0);
    })
}

const instanceList = ref<Array<{ uuid: string; meta?: Api.NetworkMeta }>>([]);
const updateInstanceList = () => {
    let insts = new Set<string>();
    let t = listInstanceIdResponse.value;
    if (t) {
        (t.running_inst_ids ?? []).forEach((u) => insts.add(Utils.UuidToStr(u)));
        (t.disabled_inst_ids ?? []).forEach((u) => insts.add(Utils.UuidToStr(u)));
    }

    const newList = Array.from(insts).map((instance: string) => {
        return {
            uuid: instance,
            meta: networkMetaCache.value[instance]
        };
    });

    if (JSON.stringify(newList) !== JSON.stringify(instanceList.value)) {
        instanceList.value = newList;
    }
}
watch(listInstanceIdResponse, updateInstanceList, { deep: false });
watch(networkMetaCache, updateInstanceList, { deep: true });
watch(instanceList, async (newVal) => {
    if (newVal) {
        const instanceIds = new Set(newVal.map(item => item.uuid));
        Object.keys(networkMetaCache.value).forEach(id => {
            if (!instanceIds.has(id)) {
                delete networkMetaCache.value[id];
            }
        });
    }
});

const selectedInstanceId = computed({
    get() {
        return instanceList.value.find((instance) => instance.uuid === instanceId.value);
    },
    set(value: any) {
        console.log("set instanceId", value);
        instanceId.value = value ? value.uuid : undefined;
    }
});
watch(selectedInstanceId, async (newVal, oldVal) => {
    if (newVal?.uuid !== oldVal?.uuid && (networkIsDisabled.value || isEditingNetwork.value)) {
        await loadCurrentNetworkConfig();
    } else {
        await loadCurrentNetworkInfo();
    }

    if (newVal?.uuid && !networkMetaCache.value[newVal.uuid]) {
        await loadNetworkMetas([newVal.uuid]);
    }
});

const needShowNetworkStatus = computed(() => {
    if (!selectedInstanceId.value) {
        // nothing selected
        return false;
    }
    if (networkIsDisabled.value) {
        // network is disabled
        return false;
    }
    if (isEditingNetwork.value) {
        // editing network
        return false;
    }
    return true;
})

const networkIsDisabled = computed(() => {
    if (!selectedInstanceId.value) {
        return false;
    }
    return (listInstanceIdResponse.value?.disabled_inst_ids ?? []).map(Utils.UuidToStr).includes(selectedInstanceId.value?.uuid);
});
watch(networkIsDisabled, async (newVal, oldVal) => {
    if (newVal !== oldVal && newVal === true) {
        await loadCurrentNetworkConfig();
    }
});

const loadCurrentNetworkConfig = async () => {
    currentNetworkConfig.value = undefined;

    if (!selectedInstanceId.value) {
        return;
    }

    let ret = await props.api.get_network_config(selectedInstanceId.value!.uuid);
    currentNetworkConfig.value = ret;
}

const stopNetwork = async () => {
    if (!selectedInstanceId.value) {
        return;
    }

    await props.api.update_network_instance_state(selectedInstanceId.value.uuid, true);
    await loadNetworkInstanceIds();
}

const confirm = useConfirm();
const confirmDeleteNetwork = (event: any) => {
    confirm.require({
        target: event.currentTarget,
        message: 'Do you want to delete this network?',
        icon: 'pi pi-info-circle',
        rejectProps: {
            label: 'Cancel',
            severity: 'secondary',
            outlined: true
        },
        acceptProps: {
            label: 'Delete',
            severity: 'danger'
        },
        accept: async () => {
            try {
                await props.api.delete_network(instanceId.value!);
            } catch (e) {
                console.error(e);
            }
            emits('update');
        },
        reject: () => {
            return;
        }
    });
};

// Config the running instance was started/patched with; base for hot patches
// and for the MP status card (switches, limit, path policies).
const runningConfig = ref<NetworkTypes.NetworkConfig | undefined>(undefined);
const runningConfigInstId = ref<string | undefined>(undefined);
const mpPatchBusy = ref(false);
let runningConfigReqSeq = 0;
let networkInfoReqSeq = 0;

const loadRunningConfig = async (instId: string) => {
    const seq = ++runningConfigReqSeq;
    runningConfigInstId.value = instId;
    try {
        const cfg = await props.api.get_network_config(instId);
        if (seq !== runningConfigReqSeq || selectedInstanceId.value?.uuid !== instId) {
            return;
        }
        runningConfig.value = cfg;
    } catch (e) {
        console.debug("Failed to load running config", e);
    }
}

const applyHotPatch = async (instId: string, patch: Api.InstanceConfigPatch) => {
    await props.api.patch_network_config!(instId, patch);
    await loadRunningConfig(instId);
}

/** Hot-applies an edit of a running instance; false when a restart is needed. */
const tryHotApply = async (cfg: NetworkTypes.NetworkConfig): Promise<boolean> => {
    if (networkIsDisabled.value || !isRunning(cfg.instance_id) || !props.api.patch_network_config) {
        return false;
    }
    const base = runningConfig.value;
    if (!base || runningConfigInstId.value !== cfg.instance_id) {
        return false;
    }
    const patch = buildHotPatch(base, cfg);
    if (patch === null) {
        return false;
    }
    if (Object.keys(patch).length > 0) {
        await applyHotPatch(cfg.instance_id, patch);
    }
    toast.add({ severity: 'success', summary: t('web.common.success'), detail: t('mp_hot_applied'), life: 2000 });
    return true;
}

const updateRunningMp = async (update: (mp: NetworkTypes.MpConfig) => NetworkTypes.MpConfig): Promise<boolean> => {
    const instId = selectedInstanceId.value?.uuid;
    if (!instId || mpPatchBusy.value) {
        return false;
    }
    mpPatchBusy.value = true;
    try {
        if (!runningConfig.value || runningConfigInstId.value !== instId) {
            await loadRunningConfig(instId);
        }
        const base = runningConfig.value;
        if (!base) {
            return false;
        }
        const mp = update(normalizeMpConfig(base.mp ?? DEFAULT_MP_CONFIG()));
        if (props.api.patch_network_config) {
            await applyHotPatch(instId, mpPatch(mp));
        } else {
            await props.api.run_network({ ...base, mp }, currentNetworkControl.remoteSave.value);
            await loadRunningConfig(instId);
        }
        return true;
    } catch (e: any) {
        console.error(e);
        toast.add({ severity: 'error', summary: 'Error', detail: t('mp_patch_failed') + ': ' + JSON.stringify(e.response?.data ?? e), life: 3000 });
        return false;
    } finally {
        mpPatchBusy.value = false;
    }
}

// Every live edit (the path runway, the MP settings card) applies at once as one hot patch; the toast
// offers to put the previous values back.
interface UndoState {
    mp?: MpConfig;
    flags?: { egress_wire_limit_bps?: string; tcp_hole_punch_mode?: string };
}
const undoable = new Map<string, UndoState>();
let undoSeq = 0;

const applyLive = async (label: string, change: LiveChange) => {
    const instId = selectedInstanceId.value?.uuid;
    if (!instId || mpPatchBusy.value || !props.api.patch_network_config) {
        return;
    }
    mpPatchBusy.value = true;
    try {
        if (!runningConfig.value || runningConfigInstId.value !== instId) {
            await loadRunningConfig(instId);
        }
        const base = runningConfig.value;
        if (!base) {
            return;
        }
        const previousMp = normalizeMpConfig(base.mp ?? DEFAULT_MP_CONFIG());
        const patch: Api.InstanceConfigPatch = {};
        const undo: UndoState = {};
        if (change.mp) {
            patch.mp = normalizeMpConfig(change.mp(previousMp));
            undo.mp = previousMp;
        }
        if (change.flags?.egress_wire_limit_bps !== undefined) {
            patch.egress_wire_limit_bps = String(change.flags.egress_wire_limit_bps);
            undo.flags = { ...undo.flags, egress_wire_limit_bps: String(base.egress_wire_limit_bps ?? 0) };
        }
        if (change.flags?.tcp_hole_punch_mode !== undefined) {
            patch.tcp_hole_punch_mode = change.flags.tcp_hole_punch_mode;
            undo.flags = { ...undo.flags, tcp_hole_punch_mode: String(base.tcp_hole_punch_mode ?? 'auto') };
        }
        await applyHotPatch(instId, patch);
        const id = `mp-undo-${++undoSeq}`;
        undoable.set(id, undo);
        toast.add({ severity: 'success', summary: label, detail: id, group: 'mp-undo', life: 6000 });
    } catch (e: any) {
        console.error(e);
        toast.add({ severity: 'error', summary: 'Error', detail: t('mp_patch_failed') + ': ' + JSON.stringify(e.response?.data ?? e), life: 3000 });
    } finally {
        mpPatchBusy.value = false;
    }
};

const onMpEdit = (label: string, update: (mp: MpConfig) => MpConfig) => applyLive(label, { mp: update });

const undoMpEdit = async (message: { detail?: unknown }) => {
    const id = String(message.detail ?? '');
    const undo = undoable.get(id);
    undoable.delete(id);
    toast.remove(message as any);
    if (!undo) {
        return;
    }
    const instId = selectedInstanceId.value?.uuid;
    if (!instId || !props.api.patch_network_config) {
        return;
    }
    const patch: Api.InstanceConfigPatch = { ...(undo.mp ? { mp: undo.mp } : {}), ...undo.flags };
    try {
        await applyHotPatch(instId, patch);
    } catch (e: any) {
        console.error(e);
        toast.add({ severity: 'error', summary: 'Error', detail: t('mp_patch_failed') + ': ' + JSON.stringify(e.response?.data ?? e), life: 3000 });
    }
};

const onMpSetPolicy = (match: MpPolicyMatch, action: MpPolicyAction | null) => updateRunningMp((mp) => action === null
    ? removePathPolicy(mp, match)
    : upsertPathPolicy(mp, {
        ...match,
        action,
        prefer_weight: action === 'prefer' ? 2 : 0,
        enabled: true,
        note: '',
    }));

const onMpReconnect = () => updateRunningMp((mp) => ({ ...mp, session_generation: mp.session_generation + 1 }));

// Congestion control is a reconnect field: patch it and rebuild the sessions in one step.
const onMpSetCongestionControl = (model: CongestionModel) => updateRunningMp((mp) => ({
    ...applyCongestionModelToMpConfig(mp, model),
    session_generation: mp.session_generation + 1,
}));

// MTU is not hot-patchable: persist it and let the next instance restart pick it up.
const onMpApplyMtu = async (mtu: number) => {
    const instId = selectedInstanceId.value?.uuid;
    if (!instId || mpPatchBusy.value) {
        return;
    }
    mpPatchBusy.value = true;
    try {
        if (!runningConfig.value || runningConfigInstId.value !== instId) {
            await loadRunningConfig(instId);
        }
        const base = runningConfig.value;
        if (!base) {
            return;
        }
        await props.api.save_config({ ...base, mtu });
        delete networkMetaCache.value[instId];
        toast.add({ severity: 'success', summary: t('web.common.success'), detail: t('mp_dp.rt.apply_mtu_note'), life: 3000 });
    } catch (e: any) {
        console.error(e);
        toast.add({ severity: 'error', summary: 'Error', detail: t('mp_patch_failed') + ': ' + JSON.stringify(e.response?.data ?? e), life: 3000 });
    } finally {
        mpPatchBusy.value = false;
    }
}

// Changes that only take effect when the instance starts again are asked for once, with their names.
const askRestart = (cfg: NetworkTypes.NetworkConfig): boolean => {
    const base = runningConfig.value;
    if (networkIsDisabled.value || !isRunning(cfg.instance_id) || !base || runningConfigInstId.value !== cfg.instance_id) {
        return false;
    }
    const fields = planConfigChange(base, cfg).restartFields;
    if (fields.length === 0) {
        return false;
    }
    confirm.require({
        group: 'restart',
        header: t('mp_restart.title'),
        message: t('mp_restart.message', [fields.join(', ')]),
        icon: 'pi pi-refresh',
        acceptProps: { label: t('mp_restart.accept') },
        rejectProps: { label: t('mp_restart.reject'), severity: 'secondary', text: true },
        accept: () => saveAndRunNewNetwork(cfg, true),
    });
    return true;
}

const saveAndRunNewNetwork = async (config?: NetworkTypes.NetworkConfig, restartConfirmed = false) => {
    const cfg = config ?? currentNetworkConfig.value;
    if (!cfg) {
        return;
    }

    const targetInstanceId = instanceId.value ?? cfg.instance_id;
    if (targetInstanceId && cfg.instance_id !== targetInstanceId) {
        cfg.instance_id = targetInstanceId;
    }

    try {
        if (await tryHotApply(cfg)) {
            isEditingNetwork.value = false;
            await loadCurrentNetworkInfo();
            return;
        }
        if (!restartConfirmed && askRestart(cfg)) {
            return;
        }
        if (networkIsDisabled.value) {
            await props.api.save_config(cfg);
            await props.api.update_network_instance_state(cfg.instance_id, false);
        } else {
            await props.api.run_network(cfg, currentNetworkControl.remoteSave.value);
        }

        delete networkMetaCache.value[cfg.instance_id];
        await loadNetworkMetas([cfg.instance_id]);

        selectedInstanceId.value = { uuid: cfg.instance_id };
        await loadNetworkInstanceIds();
        await loadCurrentNetworkInfo();
    } catch (e: any) {
        console.error(e);
        toast.add({ severity: 'error', summary: 'Error', detail: 'Failed to run network, error: ' + JSON.stringify(e.response?.data ?? e), life: 2000 });
        return;
    }

    emits('update');
    isEditingNetwork.value = false;
}

const saveNetworkConfig = async () => {
    if (!currentNetworkConfig.value) {
        return;
    }
    await props.api.save_config(currentNetworkConfig.value);

    delete networkMetaCache.value[currentNetworkConfig.value.instance_id];
    await loadNetworkMetas([currentNetworkConfig.value.instance_id]);

    toast.add({ severity: 'success', summary: t("web.common.success"), detail: t("web.device_management.config_saved"), life: 2000 });
}
const newNetwork = async () => {
    const newNetworkConfig = props.newConfigGenerator?.() ?? NetworkTypes.DEFAULT_NETWORK_CONFIG();
    await props.api.save_config(newNetworkConfig);
    selectedInstanceId.value = { uuid: newNetworkConfig.instance_id };
    currentNetworkConfig.value = newNetworkConfig;
    await loadNetworkInstanceIds();
}

const cancelEditNetwork = () => {
    isEditingNetwork.value = false;
}

const editNetwork = async () => {
    if (!instanceId.value) {
        toast.add({ severity: 'error', summary: 'Error', detail: 'No network instance selected', life: 2000 });
        return;
    }

    try {
        let ret = await props.api.get_network_config(instanceId.value!);
        console.debug("editNetwork", ret);
        currentNetworkConfig.value = ret;
        runningConfig.value = structuredClone(ret);
        runningConfigInstId.value = instanceId.value;
        isEditingNetwork.value = true; // Switch to editing mode instead
    } catch (e: any) {
        console.error(e);
        toast.add({ severity: 'error', summary: 'Error', detail: 'Failed to edit network, error: ' + JSON.stringify(e.response.data), life: 2000 });
        return;
    }
}

const loadNetworkInstanceIds = async () => {
    listInstanceIdResponse.value = await props.api.list_network_instance_ids();
}

const loadCurrentNetworkInfo = async () => {
    const seq = ++networkInfoReqSeq;
    const selected = selectedInstanceId.value?.uuid;
    if (!selected) {
        curNetworkInfo.value = null;
        resetStaleState();
        lastRefreshAt.value = undefined;
        return;
    }
    if (!needShowNetworkStatus.value) {
        curNetworkInfo.value = null;
        resetStaleState();
        lastRefreshAt.value = undefined;
        return;
    }
    if (curNetworkInfo.value?.instance_id !== selected) {
        curNetworkInfo.value = null;
        resetStaleState();
        lastRefreshAt.value = undefined;
    }

    if (runningConfigInstId.value !== selected) {
        runningConfig.value = undefined;
        await loadRunningConfig(selected);
        if (seq !== networkInfoReqSeq || selectedInstanceId.value?.uuid !== selected) {
            return;
        }
    }

    const handleTransientFailure = (
        errMsg: string,
        fallbackDetail?: Awaited<ReturnType<Api.RemoteClient['get_network_info']>>
    ) => {
        consecutiveRefreshFailures.value += 1;
        isInfoStale.value = true;
        staleErrorMsg.value = errMsg;
        if (
            hasValidSnapshotFor(selected) &&
            consecutiveRefreshFailures.value < MAX_CONSECUTIVE_REFRESH_FAILURES
        ) {
            return;
        }
        curNetworkInfo.value = {
            instance_id: selected,
            running: fallbackDetail?.running ?? false,
            error_msg: errMsg,
            detail: fallbackDetail,
        } as NetworkTypes.NetworkInstance;
    };

    let network_info: Awaited<ReturnType<Api.RemoteClient['get_network_info']>>;
    try {
        network_info = await props.api.get_network_info(selected);
    } catch (e) {
        console.debug("Failed to load current network info", e);
        if (seq !== networkInfoReqSeq || selectedInstanceId.value?.uuid !== selected) {
            return;
        }
        handleTransientFailure(t('web.device_management.network_info_unavailable'));
        return;
    }
    if (seq !== networkInfoReqSeq || selectedInstanceId.value?.uuid !== selected) {
        return;
    }

    if (!network_info) {
        handleTransientFailure(t('web.device_management.network_info_unavailable'));
        return;
    }

    if (isBackendErrorSnapshot(network_info)) {
        handleTransientFailure(
            network_info.error_msg || t('web.device_management.network_info_unavailable'),
            network_info
        );
        return;
    }

    resetStaleState();
    lastRefreshAt.value = Date.now();
    curNetworkInfo.value = {
        instance_id: selected,
        running: network_info?.running ?? false,
        error_msg: network_info?.error_msg ?? '',
        detail: network_info,
    } as NetworkTypes.NetworkInstance;
}

const exportConfig = async () => {
    if (!instanceId.value) {
        toast.add({ severity: 'error', summary: 'Error', detail: 'No network instance selected', life: 2000 });
        return;
    }

    try {
        const { instance_id, ...networkConfig } = await props.api.get_network_config(instanceId.value!);
        let { toml_config: tomlConfig, error } = await props.api.generate_config(networkConfig as NetworkTypes.NetworkConfig);
        if (error) {
            throw { response: { data: error } };
        }
        exportTomlFile(tomlConfig ?? '', instanceId.value + '.toml');
    } catch (e: any) {
        console.error(e);
        toast.add({ severity: 'error', summary: 'Error', detail: 'Failed to export network config, error: ' + JSON.stringify(e.response.data), life: 2000 });
        return;
    }
}

const importConfig = () => {
    configFile.value.click();
}

const handleFileUpload = (event: Event) => {
    const files = (event.target as HTMLInputElement).files;
    const file = files ? files[0] : null;
    if (!file) return;
    const reader = new FileReader();
    reader.onload = async (e) => {
        try {
            let tomlConfig = e.target?.result?.toString();
            if (!tomlConfig) return;
            const resp = await props.api.parse_config(tomlConfig);
            if (resp.error) {
                throw resp.error;
            }

            const config = resp.config;
            if (!config) return;

            config.instance_id = currentNetworkConfig.value?.instance_id ?? config?.instance_id;
            currentNetworkConfig.value = config;
            toast.add({ severity: 'success', summary: 'Import Success', detail: "Config file import success", life: 2000 });
        } catch (error) {
            toast.add({ severity: 'error', summary: 'Error', detail: 'Config file parse error: ' + error, life: 2000 });
        }
        configFile.value.value = null;
    }
    reader.readAsText(file);
}

const exportTomlFile = (context: string, name: string) => {
    let url = window.URL.createObjectURL(new Blob([context], { type: 'application/toml' }));
    let link = document.createElement('a');
    link.style.display = 'none';
    link.href = url;
    link.setAttribute('download', name);
    document.body.appendChild(link);
    link.click();

    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
}

const generateConfig = async (config: NetworkTypes.NetworkConfig): Promise<string> => {
    let { toml_config: tomlConfig, error } = await props.api.generate_config(config);
    if (error) {
        throw error;
    }
    return tomlConfig ?? '';
}

const syncTomlConfig = async (tomlConfig: string): Promise<void> => {
    let resp = await props.api.parse_config(tomlConfig);
    if (resp.error) {
        throw resp.error;
    };
    const config = resp.config;
    if (!config) {
        throw new Error("Parsed config is empty");
    }
    config.instance_id = currentNetworkConfig.value?.instance_id ?? config?.instance_id;
    currentNetworkConfig.value = config;
}

// 响应式屏幕宽度
const screenWidth = ref(window.innerWidth);
const updateScreenWidth = () => {
    screenWidth.value = window.innerWidth;
};

// 菜单引用和菜单项
const menuRef = ref();
const actionMenu: Ref<MenuItem[]> = ref([
    {
        label: () => t('web.device_management.edit_network'),
        icon: 'pi pi-pencil',
        visible: () => !(networkIsDisabled.value ?? true) && currentNetworkControl.editable.value,
        command: () => editNetwork()
    },
    {
        label: () => t('web.device_management.export_config'),
        icon: 'pi pi-download',
        command: () => exportConfig()
    },
    {
        label: () => t('web.device_management.delete_network'),
        icon: 'pi pi-trash',
        class: 'p-error',
        visible: () => currentNetworkControl.deletable.value,
        command: () => confirmDeleteNetwork(new Event('click'))
    }
]);

let periodFunc = new Utils.PeriodicTask(async () => {
    if (props.pauseAutoRefresh || document.visibilityState === 'hidden') {
        return;
    }
    try {
        await Promise.all([loadNetworkInstanceIds(), loadCurrentNetworkInfo()]);
    } catch (e) {
        console.debug(e);
    }
}, 1000);

onMounted(async () => {
    periodFunc.start();

    // 添加屏幕尺寸监听
    window.addEventListener('resize', updateScreenWidth);
});

onUnmounted(() => {
    periodFunc.stop();

    // 移除屏幕尺寸监听
    window.removeEventListener('resize', updateScreenWidth);
});

</script>


<template>
    <div class="device-management">
        <input type="file" @change="handleFileUpload" class="hidden" accept="application/toml" ref="configFile" />
        <ConfirmPopup></ConfirmPopup>

        <!-- 网络选择和操作按钮始终在同一行 -->
        <div class="network-header mb-3">
            <div class="flex flex-row justify-between items-center gap-2" style="align-items: center;">
                <!-- 网络选择 -->
                <div class="flex-1 min-w-0">
                    <IftaLabel class="w-full">
                        <Select v-model="selectedInstanceId" :options="instanceList" optionLabel="uuid" class="w-full"
                            inputId="dd-inst-id" :placeholder="t('web.device_management.select_network')"
                            :pt="{ root: { class: 'network-select-container' } }" :virtualScrollerOptions="{
                                lazy: true,
                                onLazyLoad: onLazyLoadNetworkMetas,
                                itemSize: 60,
                                delay: 50
                            }">
                            <template #value="slotProps">
                                <div v-if="slotProps.value" class="flex items-center content-center min-w-0">
                                    <div class="mr-4 flex-col min-w-0 flex-1">
                                        <span class="truncate block">
                                            &nbsp;
                                            <span v-if="slotProps.value.meta">
                                                {{ slotProps.value.meta.network_name }} ({{ slotProps.value.uuid }})
                                            </span>
                                            <span v-else>
                                                {{ slotProps.value.uuid }}
                                            </span>
                                        </span>
                                    </div>
                                    <Tag class="my-auto leading-3 shrink-0"
                                        :severity="isRunning(slotProps.value.uuid) ? 'success' : 'info'"
                                        :value="t(isRunning(slotProps.value.uuid) ? 'network_running' : 'network_stopped')" />
                                </div>
                                <span v-else>
                                    {{ slotProps.placeholder }}
                                </span>
                            </template>
                            <template #option="slotProps">
                                <div class="flex flex-col items-start content-center max-w-full">
                                    <div class="flex items-center min-w-0">
                                        <div class="mr-4 min-w-0 flex-1">
                                            <span class="truncate block">{{ t('network_name') }}: {{
                                                slotProps.option.meta?.network_name ?? slotProps.option.uuid }}</span>
                                        </div>
                                        <Tag class="my-auto leading-3 shrink-0"
                                            :severity="isRunning(slotProps.option.uuid) ? 'success' : 'info'"
                                            :value="t(isRunning(slotProps.option.uuid) ? 'network_running' : 'network_stopped')" />
                                    </div>
                                    <div class="max-w-full overflow-hidden text-ellipsis text-gray-500">
                                        {{ slotProps.option.uuid }}
                                    </div>
                                </div>
                            </template>
                        </Select>
                        <label class="network-label mr-2 font-medium" for="dd-inst-id">{{
                            t('web.device_management.network') }}</label>
                    </IftaLabel>
                </div>

                <!-- 简化的按钮区域 - 无论屏幕大小都显示 -->
                <div class="flex gap-2 shrink-0 button-container items-center">
                    <!-- Create/Cancel button based on state -->
                    <Button v-if="!isEditingNetwork" @click="newNetwork" icon="pi pi-plus"
                        :label="screenWidth > 640 ? t('web.device_management.create_new') : undefined"
                        :class="['create-button', screenWidth <= 640 ? 'p-button-icon-only' : '']"
                        :style="screenWidth <= 640 ? 'width: 3rem !important; height: 3rem !important; font-size: 1.2rem' : ''"
                        :tooltip="screenWidth <= 640 ? t('web.device_management.create_network') : undefined"
                        tooltipOptions="{ position: 'bottom' }" severity="primary" />

                    <Button v-else @click="cancelEditNetwork" icon="pi pi-times"
                        :label="screenWidth > 640 ? t('web.device_management.cancel_edit') : undefined"
                        :class="['cancel-button', screenWidth <= 640 ? 'p-button-icon-only' : '']"
                        :style="screenWidth <= 640 ? 'width: 3rem !important; height: 3rem !important; font-size: 1.2rem' : ''"
                        :tooltip="screenWidth <= 640 ? t('web.device_management.cancel_edit') : undefined"
                        tooltipOptions="{ position: 'bottom' }" severity="secondary" />

                    <!-- More actions menu -->
                    <Menu ref="menuRef" :model="actionMenu" :popup="true" />
                    <Button v-if="!isEditingNetwork && selectedInstanceId" icon="pi pi-ellipsis-v"
                        class="p-button-rounded flex items-center justify-center" severity="help"
                        style="width: 3rem !important; height: 3rem !important; font-size: 1.2rem"
                        @click="menuRef.toggle($event)" :aria-label="t('web.device_management.more_actions')"
                        :tooltip="t('web.device_management.more_actions')" tooltipOptions="{ position: 'bottom' }" />
                </div>
            </div>
        </div>

        <!-- Main Content Area -->
        <div class="network-content">
            <!-- Network Creation Form -->
            <div v-if="isEditingNetwork || networkIsDisabled" class="network-creation-container">
                <div class="network-creation-header flex items-center gap-2 mb-3">
                    <i class="pi pi-plus-circle text-primary text-xl"></i>
                    <h2 class="text-xl font-medium">{{ t('web.device_management.edit_network') }}</h2>
                </div>

                <div class="w-full flex gap-2 flex-wrap justify-start mb-3">
                    <Button @click="showConfigEditDialog = true" icon="pi pi-file-edit"
                        :label="t('web.device_management.edit_as_file')" iconPos="left" severity="secondary" />
                    <Button @click="importConfig" icon="pi pi-upload" :label="t('web.device_management.import_config')"
                        iconPos="left" severity="help" />
                    <Button v-if="networkIsDisabled" @click="saveNetworkConfig" :disabled="!currentNetworkConfig"
                        icon="pi pi-save" :label="t('web.device_management.save_config')" iconPos="left"
                        severity="success" />
                </div>

                <Divider />

                <Config :cur-network="currentNetworkConfig" :config-invalid="!currentNetworkConfig"
                    @run-network="saveAndRunNewNetwork"></Config>
            </div>

            <!-- Network Status (for running networks) -->
            <div v-else-if="needShowNetworkStatus" class="network-status-container">
                <div class="network-status-header flex items-center gap-2 mb-3">
                    <i class="pi pi-chart-line text-primary text-xl"></i>
                    <h2 class="text-xl font-medium">{{ t('web.device_management.network_status') }}</h2>
                </div>

                <Message
                    v-if="isInfoStale && curNetworkInfo && (curNetworkInfo.error_msg ?? '') === ''"
                    severity="warn" class="mb-3" data-testid="stale-network-info-banner">
                    {{ t('web.device_management.network_info_stale') }}<span v-if="staleErrorMsg">: {{ staleErrorMsg }}</span>
                </Message>

                <Status v-if="curNetworkInfo && (curNetworkInfo.error_msg ?? '') === ''" v-bind:cur-network-inst="curNetworkInfo"
                    :api="api" :readonly="!currentNetworkControl.editable.value"
                    :mp-config="runningConfig?.mp" :egress-wire-limit-bps="runningConfig?.egress_wire_limit_bps"
                    :mp-busy="mpPatchBusy" :mtu="runningConfig?.mtu" :tcp-hole-punch-mode="runningConfig?.tcp_hole_punch_mode" class="mb-4" @mp-set-policy="onMpSetPolicy"
                    @mp-reconnect="onMpReconnect" @mp-edit="onMpEdit" @mp-live-apply="applyLive" @mp-set-congestion-control="onMpSetCongestionControl" @mp-apply-mtu="onMpApplyMtu">
                </Status>
                <Message v-else-if="curNetworkInfo?.error_msg" severity="error" class="mb-4">{{
                    curNetworkInfo.error_msg }}</Message>
                <Message v-else severity="info" class="mb-4">{{ t('web.device_management.loading_network_status') }}
                </Message>

                <div class="text-center mt-4">
                    <Button @click="stopNetwork" :disabled="!currentNetworkControl.deletable.value"
                        :label="t('web.device_management.disable_network')" severity="danger" icon="pi pi-power-off"
                        iconPos="left" />
                </div>
            </div>

            <!-- Empty State -->
            <div v-else class="empty-state flex flex-col items-center py-12">
                <i class="pi pi-sitemap text-5xl text-secondary mb-4 opacity-50"></i>
                <div class="text-xl text-center font-medium mb-3">{{ t('web.device_management.no_network_selected') }}
                </div>
                <p class="text-secondary text-center mb-6 max-w-md">
                    {{ t('web.device_management.select_existing_network_or_create_new') }}
                </p>
                <Button @click="newNetwork" :label="t('web.device_management.create_network')" icon="pi pi-plus"
                    iconPos="left" />
            </div>
        </div>

        <!-- Keep only the config edit dialogs -->
        <!-- <ConfigEditDialog v-if="networkIsDisabled" v-model:visible="showCreateNetworkDialog"
            :cur-network="currentNetworkConfig" :generate-config="generateConfig" :save-config="saveConfig" /> -->

        <ConfigEditDialog v-model:visible="showConfigEditDialog" :cur-network="currentNetworkConfig"
            :generate-config="generateConfig" :save-config="syncTomlConfig" />

        <ConfirmDialog group="restart" />

        <Toast group="mp-undo" position="bottom-center" data-testid="mp-undo-toast">
            <template #message="{ message }">
                <div class="flex flex-1 items-center gap-3">
                    <span class="flex-1">{{ message.summary }}</span>
                    <Button size="small" text icon="pi pi-undo" :label="t('mp_runway.undo')" data-testid="mp-undo"
                        @click="undoMpEdit(message)" />
                </div>
            </template>
        </Toast>
    </div>
</template>

<style scoped>
.device-management {
    height: 100%;
    display: flex;
    flex-direction: column;
    /* hosts that mount this full-page (easytier-gui) have no padding of
       their own, so keep a safe inset here; panel chrome stays with hosts */
    padding: 0.75rem;
}

.network-content {
    flex: 1;
    overflow-y: auto;
}

/* 按钮样式 */
.button-container {
    gap: 0.5rem;
}

.create-button {
    font-weight: 600;
    min-width: 3rem;
}

/* 菜单样式定制 */
:deep(.p-menu) {
    min-width: 12rem;
    box-shadow: 0 0.5rem 1rem rgba(0, 0, 0, 0.15);
    padding: 0.25rem;
}

:deep(.p-menu .p-menuitem) {
    border-radius: 0.25rem;
}

:deep(.p-menu .p-menuitem-link) {
    padding: 0.65rem 1rem;
    font-size: 0.9rem;
}

:deep(.p-menu .p-menuitem-icon) {
    margin-right: 0.75rem;
}

:deep(.p-menu .p-menuitem.p-error .p-menuitem-text,
    .p-menu .p-menuitem.p-error .p-menuitem-icon) {
    color: var(--red-500);
}

:deep(.p-menu .p-menuitem:hover.p-error .p-menuitem-link) {
    background-color: var(--red-50);
}

/* 按钮图标样式 */
:deep(.p-button-icon-only) {
    width: 2.5rem !important;
    padding: 0.5rem !important;
}

:deep(.p-button-icon-only .p-button-icon) {
    font-size: 1rem;
}

/* 网络选择相关样式 */
.network-label {
    white-space: nowrap;
}

:deep(.network-select-container) {
    max-width: 100%;
}

/* Dark mode adaptations: surface utilities follow host theme tokens; the
   app-dark branch supplies dark fallbacks for hosts that define no tokens.
   :global must own the whole selector — mixing it with :deep in one selector
   makes the compiler drop the :deep part. */
:deep(.bg-surface-50) {
    background-color: var(--surface-ground, #f8fafc);
}

:deep(.bg-surface-0) {
    background-color: var(--surface-card, #ffffff);
}

:deep(.text-primary) {
    color: var(--primary-color, #3b82f6);
}

:deep(.text-secondary) {
    color: var(--text-color-secondary, #64748b);
}

:global(html.app-dark .device-management .bg-surface-50) {
    background-color: var(--surface-ground, #0f172a);
}

:global(html.app-dark .device-management .bg-surface-0) {
    background-color: var(--surface-card, #1e293b);
}

/* Responsive design for mobile devices */
@media (max-width: 768px) {

    /* 在小屏幕上缩短网络标签文本 */
    .network-label {
        font-size: 0.9rem;
    }
}
</style>

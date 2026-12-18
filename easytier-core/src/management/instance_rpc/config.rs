use easytier_proto::{
    api::config::{
        ConfigRpc, GetConfigRequest, GetConfigResponse, PatchConfigRequest, PatchConfigResponse,
    },
    rpc_types::{self, controller::BaseController},
};

use crate::{
    config::{api::network_config_from_toml, toml::ConfigLoader as _},
    management::apply_config_patch,
};

use super::{ReadOnlyInstanceResolver, ResolvedInstanceManagementRpc};

#[async_trait::async_trait]
impl<R> ConfigRpc for ResolvedInstanceManagementRpc<R>
where
    R: ReadOnlyInstanceResolver,
{
    type Controller = BaseController;

    async fn patch_config(
        &self,
        _: BaseController,
        request: PatchConfigRequest,
    ) -> rpc_types::error::Result<PatchConfigResponse> {
        let instance = self.instance(request.instance.as_ref())?;
        if let Some(patch) = request.patch {
            apply_config_patch(&instance, patch, self.config_patch_persistence.as_deref()).await?;
        }
        Ok(PatchConfigResponse::default())
    }

    async fn get_config(
        &self,
        _: BaseController,
        request: GetConfigRequest,
    ) -> rpc_types::error::Result<GetConfigResponse> {
        let config = self
            .instance(request.instance.as_ref())?
            .toml_config()
            .ok_or_else(|| anyhow::anyhow!("shared TOML configuration is not available"))?;
        let mut mp_scheduler_plugins =
            crate::tunnel::mp_plugin::MpSchedulerRegistry::with_builtins().schemas();
        mp_scheduler_plugins
            .extend(crate::tunnel::mp_plugin::MpCcRegistry::with_builtins().schemas());
        Ok(GetConfigResponse {
            config: Some(network_config_from_toml(&config)),
            toml_config: config.dump(),
            mp_scheduler_plugins,
            mp_providers: crate::config::mp::MP_CARRIER_KINDS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            tcp_hole_punch_modes: vec![
                "auto".to_owned(),
                "faketcp".to_owned(),
                "tcp".to_owned(),
            ],
        })
    }
}

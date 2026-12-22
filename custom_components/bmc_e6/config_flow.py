"""Config flow: BLE discovery (E5/E6) + credentials for the BMC ventilator."""
from __future__ import annotations

import base64
import re
from typing import TYPE_CHECKING, cast

import voluptuous as vol
from homeassistant import config_entries
from homeassistant.components.bluetooth import BluetoothServiceInfoBleak
from homeassistant.core import callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import TextSelector, TextSelectorConfig, TextSelectorType

from .const import (
    CONF_CLOUD_TOKENS,
    CONF_PHONE,
    CONF_PROTOCOL_PEM,
    CONF_PUSH_SECRET,
    CONF_TARGET_NAME,
    DOMAIN,
    NAME_PREFIX,
)
from .bmc_ble import auth_frames as af
from .bmc_ble.client import is_supported_advertisement, model_from_name
from .cloud import login_with_sms_code, now_iso, send_login_sms

if TYPE_CHECKING:
    from collections.abc import Mapping

    from homeassistant.config_entries import ConfigFlowResult
    from homeassistant.core import HomeAssistant
    from probatio.schema import Schema as FlowDataSchema
else:
    FlowDataSchema = object  # used only in cast() for HA probatio stubs vs runtime vol.Schema

# The name reaches filesystem paths and store keys, so keep it to what a serial can
# actually be: a crafted advertisement must not be able to break setup.
_NAME_RE = re.compile(r"^BMC_E[56][A-Za-z0-9]{1,32}$")


def _flow_schema(schema: vol.Schema) -> FlowDataSchema:
    """Runtime stays voluptuous; HA 2026.12+ types async_show_form with probatio.Schema."""
    return cast("FlowDataSchema", schema)


def _valid_target_name(name: str) -> bool:
    return bool(_NAME_RE.match(name)) and model_from_name(name) is not None


def _tokens_after_sms_login(cloud: dict, data: dict) -> dict:
    tokens = dict(cloud)
    tokens.update({
        "access_token": data["accessToken"],
        "refresh_token": data["refreshToken"],
        "expires_in": data.get("expiresIn"),
        "token_refreshed_at": now_iso(),
    })
    tokens.setdefault("client_id", "app_ios")
    tokens.setdefault("terminal", "app_ios")
    tokens.setdefault("terminal_version", "1.01.02")
    return tokens


class _CloudSmsLoginMixin:
    """Phone → SMS code login shared by options flow and config reauth."""

    if TYPE_CHECKING:
        # Mixed into ConfigFlow / OptionsFlow; declare what shared helpers use.
        hass: HomeAssistant

        def async_show_form(
            self,
            *,
            step_id: str | None = None,
            data_schema: FlowDataSchema | None = None,
            errors: dict[str, str] | None = None,
            description_placeholders: Mapping[str, str] | None = None,
            last_step: bool | None = None,
            preview: str | None = None,
        ) -> ConfigFlowResult: ...

    def __init_subclass__(cls, **kwargs):
        # ConfigFlow/OptionsFlow consume flow keywords (e.g. domain=); do not forward.
        super().__init_subclass__()

    _phone: str | None = None

    def _phone_schema(self, default: str | None = None):
        if default:
            return vol.Schema({vol.Required(CONF_PHONE, default=default): str})
        return vol.Schema({vol.Required(CONF_PHONE): str})

    @staticmethod
    def _phone_default_for_form(
        user_input, saved_phone: str | None,
    ) -> str | None:
        if user_input is not None:
            attempt = str(user_input.get(CONF_PHONE) or "").strip()
            return attempt or None
        saved = str(saved_phone or "").strip()
        return saved or None

    def _entry_cloud(self, entry) -> dict:
        return dict(entry.data.get(CONF_CLOUD_TOKENS) or {})

    async def _apply_cloud_tokens(self, entry, tokens: dict) -> None:
        coordinator = (self.hass.data.get(DOMAIN) or {}).get(entry.entry_id)
        if coordinator is not None:
            await coordinator.async_apply_cloud_tokens(tokens)

    async def _sms_phone_step(
        self,
        user_input,
        cloud: dict,
        *,
        step_id: str,
        code_step,
        saved_phone: str | None = None,
    ):
        errors: dict = {}
        if user_input is not None:
            phone = str(user_input.get(CONF_PHONE) or "").strip()
            if not phone.isdigit() or not 6 <= len(phone) <= 15:
                errors[CONF_PHONE] = "invalid_phone"
            else:
                try:
                    await send_login_sms(
                        async_get_clientsession(self.hass), cloud["base_url"], phone, cloud
                    )
                except Exception:  # never surface the phone or the raw response
                    errors["base"] = "sms_failed"
                else:
                    self._phone = phone
                    return await code_step()
        default_phone = self._phone_default_for_form(user_input, saved_phone)
        return self.async_show_form(
            step_id=step_id,
            data_schema=_flow_schema(self._phone_schema(default_phone)),
            errors=errors,
        )

    async def _sms_code_step(self, user_input, cloud: dict, *, step_id: str, on_success):
        errors: dict = {}
        if user_input is not None:
            code = str(user_input.get("code") or "").strip()
            try:
                data = await login_with_sms_code(
                    async_get_clientsession(self.hass), cloud["base_url"],
                    self._phone or "", code, cloud["terminal_id"], cloud,
                )
            except Exception:
                errors["base"] = "code_failed"
            else:
                return await on_success(_tokens_after_sms_login(cloud, data))
        return self.async_show_form(
            step_id=step_id,
            data_schema=_flow_schema(vol.Schema({vol.Required("code"): str})),
            errors=errors,
        )


class BmcE6ConfigFlow(config_entries.ConfigFlow, _CloudSmsLoginMixin, domain=DOMAIN):
    """Discovery picks the ventilator; user supplies the protocol key once."""

    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return BmcE6OptionsFlow(config_entry)

    def __init__(self) -> None:
        self.target_name: str | None = None
        self._pem: str | None = None

    async def async_step_bluetooth(self, discovery_info: BluetoothServiceInfoBleak):
        name = discovery_info.name or ""
        if not _valid_target_name(name) or not is_supported_advertisement(
            name, discovery_info.service_uuids, discovery_info.manufacturer_data
        ):
            return self.async_abort(reason="not_supported")
        await self.async_set_unique_id(name)
        self._abort_if_unique_id_configured()
        self.target_name = name
        return await self.async_step_credentials()

    async def async_step_user(self, user_input=None):
        """Manual setup when discovery is unavailable (weak signal / proxy)."""
        errors = {}
        if user_input is not None:
            name = (user_input.get(CONF_TARGET_NAME) or "").strip()
            if not name.startswith(NAME_PREFIX) or not _valid_target_name(name):
                errors[CONF_TARGET_NAME] = "invalid_name"
            else:
                await self.async_set_unique_id(name)
                self._abort_if_unique_id_configured()
                self.target_name = name
                return await self.async_step_credentials()
        schema = vol.Schema({
            vol.Required(CONF_TARGET_NAME): str,
        })
        return self.async_show_form(step_id="user", data_schema=_flow_schema(schema), errors=errors,
                                    description_placeholders={
                                        "hint": "Advertisement name BMC_<serial>, e.g. BMC_E6xxxxxxxx (E5/E6 only)."
                                    })

    async def async_step_credentials(self, user_input=None):
        """Protocol RSA key stays local; it is never bundled with the integration."""
        errors = {}
        if user_input is not None:
            encoded = (user_input.get(CONF_PROTOCOL_PEM) or "").strip()
            try:
                # Single-line Base64 keeps the PASSWORD mask effective (HA
                # ignores PASSWORD on multiline textareas). Decoded for storage.
                pem_bytes = base64.b64decode(encoded, validate=True)
                n, _e, _d = af.parse_pkcs1_private_pem(pem_bytes)
                if n.bit_length() != 1024:
                    raise ValueError("not an RSA-1024 key")
                pem = pem_bytes.decode("ascii")
            except Exception:
                errors[CONF_PROTOCOL_PEM] = "invalid_pem"  # parsed at config time, never logged
            if not errors:
                self._pem = pem
                return await self.async_step_cloud()
        schema = vol.Schema({
            vol.Required(CONF_PROTOCOL_PEM): TextSelector(
                TextSelectorConfig(type=TextSelectorType.PASSWORD)
            ),
        })
        return self.async_show_form(step_id="credentials", data_schema=_flow_schema(schema), errors=errors,
                                    description_placeholders={
                                        "hint": "Base64-encoded PKCS#1 PEM (single line, see tools/ to encode)."
                                    })

    async def async_step_cloud(self, user_input=None):
        """Optional cloud backup credentials (all fields empty = BLE only)."""
        errors = {}
        if user_input is not None:
            tokens = {}
            for key in ("access_token", "refresh_token", "serial", "terminal_id", "base_url"):
                value = (user_input.get(key) or "").strip()
                if value:
                    tokens[key] = value
            if tokens and len(tokens) < 5:
                errors["base"] = "cloud_incomplete"
            else:
                data = {CONF_TARGET_NAME: self.target_name, CONF_PROTOCOL_PEM: self._pem}
                if tokens:
                    data[CONF_CLOUD_TOKENS] = tokens
                secret = (user_input.get(CONF_PUSH_SECRET) or "").strip()
                if secret:
                    # Turns on the mini-agent push webhook for this entry.
                    data[CONF_PUSH_SECRET] = secret
                return self.async_create_entry(title=self.target_name or "BMC ventilator", data=data)
        schema = vol.Schema({
            vol.Optional("access_token"): TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD)),
            vol.Optional("refresh_token"): TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD)),
            vol.Optional("serial"): str,
            vol.Optional("terminal_id"): str,
            vol.Optional("base_url"): str,
            vol.Optional(CONF_PUSH_SECRET): TextSelector(
                TextSelectorConfig(type=TextSelectorType.PASSWORD)
            ),
        })
        return self.async_show_form(step_id="cloud", data_schema=_flow_schema(schema), errors=errors,
                                    description_placeholders={
                                        "hint": "Optional Remot cloud backup: all five fields, or leave all empty for BLE only. "
                                                "Optional push secret turns on the mini-agent webhook."
                                    })

    async def async_step_reauth(self, entry_data=None):
        """Start official reauthentication when cloud tokens expire."""
        entry = self._get_reauth_entry()
        cloud = self._entry_cloud(entry)
        if not cloud.get("base_url") or not cloud.get("terminal_id"):
            return self.async_abort(reason="cloud_not_configured")
        return await self.async_step_reauth_phone()

    async def async_step_reauth_phone(self, user_input=None):
        entry = self._get_reauth_entry()
        return await self._sms_phone_step(
            user_input,
            self._entry_cloud(entry),
            step_id="reauth_phone",
            code_step=self.async_step_reauth_code,
            saved_phone=entry.data.get(CONF_PHONE),
        )

    async def _reauth_finish(self, tokens: dict):
        entry = self._get_reauth_entry()
        await self._apply_cloud_tokens(entry, tokens)
        data_updates: dict = {CONF_CLOUD_TOKENS: tokens}
        if self._phone:
            data_updates[CONF_PHONE] = self._phone
        return self.async_update_and_abort(entry, data_updates=data_updates)

    async def async_step_reauth_code(self, user_input=None):
        entry = self._get_reauth_entry()
        return await self._sms_code_step(
            user_input, self._entry_cloud(entry),
            step_id="reauth_code", on_success=self._reauth_finish,
        )


class BmcE6OptionsFlow(config_entries.OptionsFlow, _CloudSmsLoginMixin):
    """Re-authenticate the cloud channel with an SMS code.

    Manual trigger only: the flow sends one SMS when the user asks for it, then
    exchanges the code for a token pair this integration owns. Nothing here runs
    on a schedule, so the vendor is never billed for unattended logins.
    """

    def __init__(self, entry) -> None:
        self._entry = entry
        self._phone: str | None = None

    async def async_step_init(self, user_input=None):
        cloud = self._entry_cloud(self._entry)
        if not cloud.get("base_url") or not cloud.get("terminal_id"):
            return self.async_abort(reason="cloud_not_configured")
        return await self._sms_phone_step(
            user_input,
            cloud,
            step_id="init",
            code_step=self.async_step_code,
            saved_phone=self._entry.data.get(CONF_PHONE),
        )

    async def _options_finish(self, tokens: dict):
        new_data = dict(self._entry.data)
        new_data[CONF_CLOUD_TOKENS] = tokens
        if self._phone:
            new_data[CONF_PHONE] = self._phone
        self.hass.config_entries.async_update_entry(self._entry, data=new_data)
        await self._apply_cloud_tokens(self._entry, tokens)
        return self.async_create_entry(title="", data={})

    async def async_step_code(self, user_input=None):
        return await self._sms_code_step(
            user_input, self._entry_cloud(self._entry),
            step_id="code", on_success=self._options_finish,
        )

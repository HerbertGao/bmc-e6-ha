#!/usr/bin/env python3
"""Offline tests for official HA reauth and shared SMS login steps."""
from __future__ import annotations

import asyncio
import sys
import types
import unittest
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import _bootstrap  # noqa: F401


def _ensure_ha_stubs() -> None:
    if "homeassistant" in sys.modules:
        return

    ha = types.ModuleType("homeassistant")
    sys.modules["homeassistant"] = ha

    ha_core = types.ModuleType("homeassistant.core")
    ha_core.HomeAssistant = object
    ha_core.callback = lambda f: f
    sys.modules["homeassistant.core"] = ha_core

    ha_ce = types.ModuleType("homeassistant.config_entries")

    class _FlowMeta(type):
        def __init_subclass__(cls, domain=None, **kwargs):
            super().__init_subclass__()

    ha_ce.ConfigFlow = _FlowMeta("ConfigFlow", (), {})
    ha_ce.OptionsFlow = type("OptionsFlow", (), {})
    ha_ce.SOURCE_REAUTH = "reauth"
    sys.modules["homeassistant.config_entries"] = ha_ce
    ha.config_entries = ha_ce

    ha_bt = types.ModuleType("homeassistant.components.bluetooth")
    ha_bt.BluetoothServiceInfoBleak = object
    sys.modules["homeassistant.components"] = types.ModuleType("homeassistant.components")
    sys.modules["homeassistant.components.bluetooth"] = ha_bt

    ha_aio = types.ModuleType("homeassistant.helpers.aiohttp_client")
    ha_aio.async_get_clientsession = lambda hass: Mock()
    sys.modules["homeassistant.helpers"] = types.ModuleType("homeassistant.helpers")
    sys.modules["homeassistant.helpers.aiohttp_client"] = ha_aio

    ha_sel = types.ModuleType("homeassistant.helpers.selector")
    ha_sel.TextSelector = object
    ha_sel.TextSelectorConfig = object
    ha_sel.TextSelectorType = types.SimpleNamespace(PASSWORD="password")
    sys.modules["homeassistant.helpers.selector"] = ha_sel

    ha_upd = types.ModuleType("homeassistant.helpers.update_coordinator")

    class DataUpdateCoordinator:
        def __init__(self, hass, logger, name, update_interval):
            self.hass = hass
            self.data = None

        def async_set_updated_data(self, data):
            self.data = data

    ha_upd.DataUpdateCoordinator = DataUpdateCoordinator
    ha_upd.UpdateFailed = type("UpdateFailed", (Exception,), {})
    sys.modules["homeassistant.helpers.update_coordinator"] = ha_upd

    vol = types.ModuleType("voluptuous")
    vol.Schema = lambda x: x
    vol.Required = lambda x, **k: x
    vol.Optional = lambda x, **k: x
    sys.modules["voluptuous"] = vol


_ensure_ha_stubs()

from bmc_e6.config_flow import (  # noqa: E402
    BmcE6ConfigFlow,
    BmcE6OptionsFlow,
    _CloudSmsLoginMixin,
    _tokens_after_sms_login,
)
from bmc_e6.coordinator import BmcE6Coordinator  # noqa: E402
from bmc_e6.const import CONF_CLOUD_TOKENS, CONF_PHONE  # noqa: E402


def _cloud_entry_data():
    return {
        CONF_CLOUD_TOKENS: {
            "access_token": "OLD",
            "refresh_token": "REF",
            "serial": "SN",
            "terminal_id": "TID",
            "base_url": "https://example.invalid",
        }
    }


class _SmsProbe(_CloudSmsLoginMixin):
    def __init__(self, hass):
        self.hass = hass
        self._shown = []

    def async_show_form(self, **kwargs):
        self._shown.append(kwargs)
        return {"type": "form", **kwargs}


class CoordinatorReauthTests(unittest.IsolatedAsyncioTestCase):
    async def test_auth_failure_calls_async_start_reauth(self):
        entry = MagicMock()
        entry.async_start_reauth = Mock()

        hass = MagicMock()
        cloud = AsyncMock()
        cloud.ensure_auth = AsyncMock(
            side_effect=RuntimeError("CloudAuthError: token expired")
        )

        coord = BmcE6Coordinator(
            hass,
            target_name="BMC_E6TEST0001",
            pem_path="/tmp/unused.pem",
            cloud_client=cloud,
            config_entry=entry,
        )
        coord._ble_enabled = False
        coord.data = {"records": {}}

        await coord._async_update_data()
        entry.async_start_reauth.assert_called_once_with(hass)

    async def test_non_auth_failure_does_not_start_reauth(self):
        entry = MagicMock()
        entry.async_start_reauth = Mock()

        hass = MagicMock()
        cloud = AsyncMock()
        cloud.ensure_auth = AsyncMock(side_effect=RuntimeError("timeout"))

        coord = BmcE6Coordinator(
            hass,
            target_name="BMC_E6TEST0001",
            pem_path="/tmp/unused.pem",
            cloud_client=cloud,
            config_entry=entry,
        )
        coord._ble_enabled = False
        coord.data = {"records": {}}

        await coord._async_update_data()
        entry.async_start_reauth.assert_not_called()


class SmsStepTests(unittest.IsolatedAsyncioTestCase):
    async def test_phone_step_without_submit_does_not_send_sms(self):
        probe = _SmsProbe(hass=MagicMock())
        cloud = _cloud_entry_data()[CONF_CLOUD_TOKENS]

        with patch("bmc_e6.config_flow.send_login_sms", new_callable=AsyncMock) as send:
            result = await probe._sms_phone_step(
                None, cloud, step_id="reauth_phone", code_step=AsyncMock()
            )

        send.assert_not_called()
        self.assertEqual(result["type"], "form")
        self.assertEqual(result["step_id"], "reauth_phone")

    async def test_phone_step_prefills_saved_number(self):
        probe = _SmsProbe(hass=MagicMock())
        cloud = _cloud_entry_data()[CONF_CLOUD_TOKENS]

        with (
            patch("bmc_e6.config_flow.send_login_sms", new_callable=AsyncMock),
            patch.object(probe, "_phone_schema", wraps=probe._phone_schema) as schema_fn,
        ):
            await probe._sms_phone_step(
                None,
                cloud,
                step_id="reauth_phone",
                code_step=AsyncMock(),
                saved_phone="13900139000",
            )

        schema_fn.assert_called_once_with("13900139000")

    def test_phone_default_for_form(self):
        self.assertIsNone(_CloudSmsLoginMixin._phone_default_for_form(None, None))
        self.assertEqual(
            _CloudSmsLoginMixin._phone_default_for_form(None, "13900139000"),
            "13900139000",
        )
        self.assertEqual(
            _CloudSmsLoginMixin._phone_default_for_form({CONF_PHONE: "13800138000"}, "139"),
            "13800138000",
        )

    async def test_phone_submit_sends_sms_once(self):
        probe = _SmsProbe(hass=MagicMock())
        cloud = _cloud_entry_data()[CONF_CLOUD_TOKENS]
        code_step = AsyncMock(return_value={"type": "form", "step_id": "reauth_code"})

        with patch("bmc_e6.config_flow.send_login_sms", new_callable=AsyncMock) as send:
            result = await probe._sms_phone_step(
                {CONF_PHONE: "13800138000"}, cloud,
                step_id="reauth_phone", code_step=code_step,
            )

        send.assert_awaited_once()
        code_step.assert_awaited_once()
        self.assertEqual(result["step_id"], "reauth_code")
        self.assertEqual(probe._phone, "13800138000")


class ConfigFlowReauthTests(unittest.IsolatedAsyncioTestCase):
    async def test_reauth_updates_entry_via_abort_not_create(self):
        entry = MagicMock()
        entry.entry_id = "entry-1"
        entry.data = _cloud_entry_data()

        flow = BmcE6ConfigFlow()
        flow.hass = MagicMock()
        flow.hass.data = {"bmc_e6": {}}
        flow.hass.config_entries = MagicMock()
        flow._get_reauth_entry = Mock(return_value=entry)
        flow._apply_cloud_tokens = AsyncMock()
        flow.async_update_and_abort = Mock(return_value={"type": "create_entry"})

        tokens = _tokens_after_sms_login(
            entry.data[CONF_CLOUD_TOKENS],
            {"accessToken": "NEW", "refreshToken": "NREF", "expiresIn": 3600},
        )
        flow._phone = "13800138000"
        await flow._reauth_finish(tokens)

        flow._apply_cloud_tokens.assert_awaited_once_with(entry, tokens)
        flow.async_update_and_abort.assert_called_once_with(
            entry,
            data_updates={
                CONF_CLOUD_TOKENS: tokens,
                CONF_PHONE: "13800138000",
            },
        )
        flow.hass.config_entries.async_create_entry.assert_not_called()

    async def test_reauth_finish_without_phone_omits_phone_key(self):
        entry = MagicMock()
        entry.data = {**_cloud_entry_data(), CONF_PHONE: "13800138000"}

        flow = BmcE6ConfigFlow()
        flow.hass = MagicMock()
        flow._get_reauth_entry = Mock(return_value=entry)
        flow._apply_cloud_tokens = AsyncMock()
        flow.async_update_and_abort = Mock(return_value={"type": "create_entry"})
        flow._phone = None

        tokens = _tokens_after_sms_login(
            entry.data[CONF_CLOUD_TOKENS],
            {"accessToken": "NEW", "refreshToken": "NREF", "expiresIn": 3600},
        )
        await flow._reauth_finish(tokens)

        flow.async_update_and_abort.assert_called_once_with(
            entry, data_updates={CONF_CLOUD_TOKENS: tokens},
        )


class OptionsFlowPhoneTests(unittest.IsolatedAsyncioTestCase):
    async def test_sms_code_failure_does_not_persist_phone(self):
        probe = _SmsProbe(hass=MagicMock())
        probe._phone = "13800138000"
        on_success = AsyncMock()
        cloud = _cloud_entry_data()[CONF_CLOUD_TOKENS]

        with patch(
            "bmc_e6.config_flow.login_with_sms_code",
            new_callable=AsyncMock,
            side_effect=RuntimeError("bad code"),
        ):
            result = await probe._sms_code_step(
                {"code": "000000"},
                cloud,
                step_id="code",
                on_success=on_success,
            )

        self.assertEqual(result["type"], "form")
        on_success.assert_not_called()

    async def test_options_finish_persists_phone(self):
        entry = MagicMock()
        entry.data = _cloud_entry_data()

        flow = BmcE6OptionsFlow(entry)
        flow.hass = MagicMock()
        flow._phone = "13800138000"
        flow._apply_cloud_tokens = AsyncMock()
        flow.async_create_entry = Mock(return_value={"type": "create_entry"})

        tokens = _tokens_after_sms_login(
            entry.data[CONF_CLOUD_TOKENS],
            {"accessToken": "NEW", "refreshToken": "NREF", "expiresIn": 3600},
        )
        await flow._options_finish(tokens)

        flow.hass.config_entries.async_update_entry.assert_called_once()
        new_data = flow.hass.config_entries.async_update_entry.call_args.kwargs["data"]
        self.assertEqual(new_data[CONF_PHONE], "13800138000")


if __name__ == "__main__":
    unittest.main()
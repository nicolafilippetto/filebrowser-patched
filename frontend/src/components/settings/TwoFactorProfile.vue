<template>
  <form class="card" v-if="status" @submit.prevent="submit">
    <div class="card-title">
      <h2>{{ t("twoFactor.title") }}</h2>
    </div>

    <div class="card-content">
      <recovery-codes
        v-if="codes.length > 0"
        :codes="codes"
        :username="authStore.user!.username"
      />

      <template v-else-if="setup">
        <setup-code :uri="setup.uri" :secret="setup.secret" />
        <input
          class="input input--block"
          type="text"
          inputmode="numeric"
          autocomplete="one-time-code"
          :placeholder="t('twoFactor.code')"
          v-model="code"
          name="twoFactorNewCode"
        />
      </template>

      <template v-else>
        <template v-if="status.enabled">
          <p>
            <strong>{{ t("twoFactor.enabled") }}</strong>
          </p>
          <p>
            {{ t("twoFactor.codesLeft", { count: status.recoveryCodes }) }}
          </p>
        </template>
        <p class="small">
          {{
            t(status.enabled ? "twoFactor.changeHelp" : "twoFactor.enableHelp")
          }}
          <template v-if="status.required">
            {{ t("twoFactor.isRequired") }}
          </template>
        </p>
        <input
          class="input input--block"
          type="password"
          autocomplete="current-password"
          :placeholder="t('settings.currentPassword')"
          v-model="password"
          name="twoFactorPassword"
        />
        <input
          v-if="status.enabled"
          class="input input--block"
          type="text"
          autocomplete="one-time-code"
          :placeholder="t('twoFactor.codeOrRecovery')"
          v-model="code"
          name="twoFactorCode"
        />
      </template>
    </div>

    <div class="card-action">
      <button
        v-if="codes.length > 0"
        type="button"
        class="button button--flat"
        @click="codes = []"
      >
        {{ t("twoFactor.saved") }}
      </button>
      <template v-else>
        <button
          v-if="setup"
          type="button"
          class="button button--flat button--grey"
          @click="setup = null"
        >
          {{ t("buttons.cancel") }}
        </button>
        <button
          v-else-if="status.enabled && !status.required"
          type="button"
          class="button button--flat button--red"
          name="twoFactorDisable"
          @click="disable"
        >
          {{ t("twoFactor.disable") }}
        </button>
        <input
          class="button button--flat"
          type="submit"
          name="twoFactorSubmit"
          :value="
            t(
              setup
                ? 'twoFactor.confirm'
                : status.enabled
                  ? 'twoFactor.changePhone'
                  : 'twoFactor.enable'
            )
          "
        />
      </template>
    </div>
  </form>
</template>

<script setup lang="ts">
import { twofactor as api } from "@/api";
import { StatusError } from "@/api/utils";
import RecoveryCodes from "@/components/twofactor/RecoveryCodes.vue";
import SetupCode from "@/components/twofactor/SetupCode.vue";
import { useAuthStore } from "@/stores/auth";
import { inject, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";

const authStore = useAuthStore();
const { t } = useI18n();

const $showSuccess = inject<IToastSuccess>("$showSuccess")!;
const $showError = inject<IToastError>("$showError")!;

const status = ref<TwoFactorStatus | null>(null);
const setup = ref<TwoFactorSetup | null>(null);
const codes = ref<string[]>([]);
const password = ref("");
const code = ref("");

const id = authStore.user!.id;

const run = async (fn: () => Promise<void>) => {
  try {
    await fn();
    status.value = await api.get(id);
    password.value = "";
  } catch (e: any) {
    const status = e instanceof StatusError ? e.status : undefined;
    if (status === 400 || status === 403) {
      $showError(t("twoFactor.wrong"), false);
    } else if (status === 429) {
      $showError(t("errors.tooManyAttempts"), false);
    } else {
      $showError(e);
    }
  } finally {
    code.value = "";
  }
};

onMounted(() => run(async () => {}));

const submit = () =>
  run(async () => {
    if (setup.value) {
      codes.value = await api.confirm(id, code.value);
      setup.value = null;
    } else {
      setup.value = await api.begin(id, password.value, code.value);
    }
  });

const disable = () =>
  run(async () => {
    await api.remove(id, password.value, code.value);
    $showSuccess(t("twoFactor.disabled"));
  });
</script>

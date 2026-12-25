<template>
  <div class="card" v-if="status">
    <div class="card-title">
      <h2>{{ t("twoFactor.title") }}</h2>
    </div>

    <div class="card-content">
      <p>
        <strong>{{
          t(status.enabled ? "twoFactor.enabled" : "twoFactor.notEnabled")
        }}</strong>
      </p>
      <p v-if="status.enabled">
        {{ t("twoFactor.codesLeft", { count: status.recoveryCodes }) }}
      </p>
      <p>
        <input
          type="checkbox"
          name="twoFactorRequired"
          :checked="status.required"
          @click.prevent="toggle"
        />
        {{ t("twoFactor.required") }}
      </p>
      <p class="small">{{ t("twoFactor.requiredHelp") }}</p>
      <p class="small" v-if="status.enabled">{{ t("twoFactor.resetHelp") }}</p>
    </div>

    <div class="card-action" v-if="status.enabled && !isSelf">
      <button
        type="button"
        class="button button--flat button--red"
        name="twoFactorReset"
        @click="reset"
      >
        {{ t("twoFactor.reset") }}
      </button>
    </div>
  </div>
</template>

<script setup lang="ts">
import { twofactor as api } from "@/api";
import { StatusError } from "@/api/utils";
import { useAuthStore } from "@/stores/auth";
import { useLayoutStore } from "@/stores/layout";
import { computed, inject, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";

const props = defineProps<{ userId: number }>();

const authStore = useAuthStore();
const layoutStore = useLayoutStore();
const { t } = useI18n();

const $showSuccess = inject<IToastSuccess>("$showSuccess")!;
const $showError = inject<IToastError>("$showError")!;

const status = ref<TwoFactorStatus | null>(null);
// Administrators turn off their own from the profile, with a code.
const isSelf = computed(() => props.userId === authStore.user?.id);

const load = async () => {
  try {
    status.value = await api.get(props.userId);
  } catch (e: any) {
    $showError(e);
  }
};
onMounted(load);

const withPassword = (fn: (password: string) => Promise<void>) =>
  layoutStore.showHover({
    prompt: "current-password",
    confirm: async (event: Event, currentPassword: string) => {
      event.preventDefault();
      layoutStore.closeHovers();
      try {
        await fn(currentPassword);
        $showSuccess(t("settings.userUpdated"));
      } catch (e: any) {
        if (e instanceof StatusError && e.status === 400) {
          $showError(t("twoFactor.wrongPassword"), false);
        } else {
          $showError(e);
        }
      }
      // Whoever requires it for themselves without having it is logged out.
      if (authStore.isLoggedIn) await load();
    },
  });

const toggle = () => {
  const required = !status.value!.required;
  withPassword((password) => api.require(props.userId, required, password));
};

const reset = () =>
  withPassword((password) => api.remove(props.userId, password));
</script>

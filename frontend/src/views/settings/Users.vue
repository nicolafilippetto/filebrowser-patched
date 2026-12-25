<template>
  <errors v-if="error" :errorCode="error.status" />
  <div class="row" v-else-if="!layoutStore.loading">
    <div class="column">
      <div class="card">
        <div class="card-title">
          <h2>{{ t("settings.users") }}</h2>
          <router-link to="/settings/users/new"
            ><button class="button">
              {{ t("buttons.new") }}
            </button></router-link
          >
        </div>

        <div class="card-content full">
          <table>
            <tr>
              <th>{{ t("settings.username") }}</th>
              <th>{{ t("settings.admin") }}</th>
              <th>{{ t("settings.scope") }}</th>
              <th v-if="twoFactor">{{ t("twoFactor.short") }}</th>
              <th></th>
            </tr>

            <tr v-for="user in users" :key="user.id">
              <td>{{ user.username }}</td>
              <td>
                <i v-if="user.perm.admin" class="material-icons">done</i
                ><i v-else class="material-icons">close</i>
              </td>
              <td>{{ user.scope }}</td>
              <td v-if="twoFactor">{{ twoFactorOf(user.id) }}</td>
              <td class="small">
                <router-link :to="'/settings/users/' + user.id"
                  ><i class="material-icons">mode_edit</i></router-link
                >
              </td>
            </tr>
          </table>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { useLayoutStore } from "@/stores/layout";
import { twofactor as twoFactorApi, users as api } from "@/api";
import Errors from "@/views/Errors.vue";
import { onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { StatusError } from "@/api/utils";
import { authMethod } from "@/utils/constants";

const error = ref<StatusError | null>(null);
const users = ref<IUser[]>([]);
const twoFactor = ref<Record<number, TwoFactorStatus> | null>(null);

const layoutStore = useLayoutStore();
const { t } = useI18n();

const twoFactorOf = (id: number) => {
  const status = twoFactor.value![id];
  if (status?.enabled) return t("twoFactor.enabled");
  return status?.required ? t("twoFactor.missing") : "—";
};

onMounted(async () => {
  layoutStore.loading = true;

  try {
    if (authMethod === "json") twoFactor.value = await twoFactorApi.getAll();
    users.value = await api.getAll();
  } catch (err) {
    if (err instanceof Error) {
      error.value = err;
    }
  } finally {
    layoutStore.loading = false;
  }
});
</script>

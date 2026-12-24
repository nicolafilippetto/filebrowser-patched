<template>
  <errors v-if="error" :errorCode="error.status" />
  <div class="row" v-else>
    <div class="column audit">
      <div class="card">
        <div class="card-title">
          <h2>{{ t("settings.activityLog") }}</h2>
        </div>

        <div class="card-content" v-if="!enabled">
          <p>{{ t("settings.activityUnavailable") }}</p>
        </div>

        <template v-else>
          <div class="card-content">
            <p class="small" v-if="retentionDays > 0">
              {{ t("settings.activityHelp", { days: retentionDays }) }}
            </p>
            <form class="audit-filters" @submit.prevent="reload">
              <label class="audit-search">
                {{ t("buttons.search") }}
                <input
                  id="audit-query"
                  class="input input--block"
                  type="search"
                  v-model="query"
                  :placeholder="t('settings.activitySearch')"
                />
              </label>
              <label>
                {{ t("settings.activityAction") }}
                <select
                  id="audit-action"
                  class="input input--block"
                  v-model="action"
                >
                  <option value="">{{ t("settings.activityAll") }}</option>
                  <option v-for="name in actions" :key="name" :value="name">
                    {{ t(`settings.activityActions.${name}`) }}
                  </option>
                </select>
              </label>
              <label>
                {{ t("settings.activityResult") }}
                <select
                  id="audit-result"
                  class="input input--block"
                  v-model="result"
                >
                  <option value="">{{ t("settings.activityAll") }}</option>
                  <option v-for="name in results" :key="name" :value="name">
                    {{ t(`settings.activityResults.${name}`) }}
                  </option>
                </select>
              </label>
              <label>
                {{ t("settings.activityFrom") }}
                <input
                  id="audit-from"
                  class="input input--block"
                  type="date"
                  v-model="from"
                />
              </label>
              <label>
                {{ t("settings.activityTo") }}
                <input
                  id="audit-to"
                  class="input input--block"
                  type="date"
                  v-model="to"
                />
              </label>
            </form>
          </div>

          <div class="card-content full" v-if="events.length > 0">
            <table>
              <thead>
                <tr>
                  <th>{{ t("settings.activityTime") }}</th>
                  <th>{{ t("settings.username") }}</th>
                  <th>{{ t("settings.activityAction") }}</th>
                  <th>{{ t("settings.activityWhat") }}</th>
                  <th>{{ t("settings.activityResult") }}</th>
                  <th>IP</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="event in events" :key="event.id">
                  <td class="audit-fixed">{{ formatTime(event.time) }}</td>
                  <td>{{ userName(event) }}</td>
                  <td>{{ translate("activityActions", event.action) }}</td>
                  <td class="audit-what">
                    <div v-if="event.path || event.target">
                      {{ event.path
                      }}<template v-if="event.path && event.target">
                        → </template
                      >{{ event.target }}
                    </div>
                    <div class="small" v-if="notes(event)">
                      {{ notes(event) }}
                    </div>
                  </td>
                  <td :class="{ 'audit-refused': event.result !== 'ok' }">
                    {{ translate("activityResults", event.result) }}
                  </td>
                  <td class="audit-fixed">{{ event.ip }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <h2 class="message" v-else-if="!loading">
            <i class="material-icons">sentiment_dissatisfied</i>
            <span>{{ t("settings.activityNone") }}</span>
          </h2>

          <div class="card-action" v-if="loading || next">
            <button
              id="audit-more"
              class="button button--flat"
              :disabled="loading"
              @click="load"
            >
              {{ loading ? t("files.loading") : t("settings.activityMore") }}
            </button>
          </div>
        </template>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { audit as api } from "@/api";
import { StatusError } from "@/api/utils";
import Errors from "@/views/Errors.vue";
import dayjs from "dayjs";
import { onBeforeUnmount, onMounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

const { t, te } = useI18n();

const actions = [
  "login",
  "logout",
  "signup",
  "upload",
  "edit",
  "createDir",
  "copy",
  "move",
  "delete",
  "download",
  "view",
  "shareCreate",
  "shareDelete",
  "shareOpen",
  "shareDownload",
  "userCreate",
  "userEdit",
  "userDelete",
  "settingsEdit",
  "command",
];
const results = ["ok", "denied", "blocked", "failed"];

const query = ref("");
const action = ref("");
const result = ref("");
const from = ref("");
const to = ref("");

const events = ref<AuditEvent[]>([]);
const next = ref("");
const enabled = ref(true);
const retentionDays = ref(0);
const loading = ref(false);
const error = ref<StatusError | null>(null);

let request: AbortController | null = null;
let typing: number | undefined;

const load = async () => {
  request?.abort();
  const current = (request = new AbortController());
  loading.value = true;

  const params: SearchParams = { limit: "100" };
  if (query.value.trim()) params.query = query.value.trim();
  if (action.value) params.action = action.value;
  if (result.value) params.result = result.value;
  if (from.value) params.from = String(dayjs(from.value).unix());
  if (to.value) params.to = String(dayjs(to.value).add(1, "day").unix());

  try {
    // A long log is searched a part at a time: go on until something is found.
    let found = 0;
    do {
      if (next.value) params.before = next.value;
      const page = await api.search(params, current.signal);
      if (current !== request) return;
      enabled.value = page.enabled;
      retentionDays.value = page.retentionDays;
      events.value.push(...page.events);
      next.value = page.next;
      found = page.events.length;
    } while (found === 0 && next.value);
  } catch (err) {
    if (current === request && err instanceof StatusError && !err.is_canceled) {
      error.value = err;
    }
  } finally {
    if (current === request) loading.value = false;
  }
};

const reload = () => {
  window.clearTimeout(typing);
  events.value = [];
  next.value = "";
  return load();
};

watch([action, result, from, to], reload);
watch(query, () => {
  window.clearTimeout(typing);
  typing = window.setTimeout(reload, 400);
});

onMounted(load);
onBeforeUnmount(() => {
  window.clearTimeout(typing);
  request?.abort();
  request = null;
});

const formatTime = (time: string) => dayjs(time).format("L LTS");

const translate = (group: string, name: string) => {
  const key = `settings.${group}.${name}`;
  return te(key) || te(key, "en") ? t(key) : name;
};

const userName = (event: AuditEvent) => {
  if (event.user) return event.user;
  return event.share ? t("settings.activityVisitor") : "—";
};

const notes = (event: AuditEvent) => {
  // These are the names of files and what was typed.
  if (["download", "command"].includes(event.action)) return event.detail;
  const all = (event.detail || "")
    .split(", ")
    .filter(Boolean)
    .map((detail) => translate("activityDetails", detail));
  if (event.share) all.push(`/share/${event.share}`);
  return all.join(", ");
};
</script>

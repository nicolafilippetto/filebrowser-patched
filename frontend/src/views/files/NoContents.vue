<template>
  <div>
    <header-bar>
      <action icon="close" :label="t('buttons.close')" @action="close()" />
      <title>{{ fileStore.req?.name ?? "" }}</title>
    </header-bar>

    <h2 class="message">
      <i class="material-icons">lock</i>
      <span>{{ t("files.noContents") }}</span>
    </h2>
  </div>
</template>

<script setup lang="ts">
import HeaderBar from "@/components/header/HeaderBar.vue";
import Action from "@/components/header/Action.vue";
import { useFileStore } from "@/stores/file";
import url from "@/utils/url";
import { onBeforeUnmount, onMounted } from "vue";
import { useI18n } from "vue-i18n";
import { useRoute, useRouter } from "vue-router";

const { t } = useI18n();
const fileStore = useFileStore();
const route = useRoute();
const router = useRouter();

const close = () => router.push({ path: url.removeLastDir(route.path) + "/" });

const keyEvent = (event: KeyboardEvent) => {
  if (event.key === "Escape") close();
};
onMounted(() => window.addEventListener("keydown", keyEvent));
onBeforeUnmount(() => window.removeEventListener("keydown", keyEvent));
</script>

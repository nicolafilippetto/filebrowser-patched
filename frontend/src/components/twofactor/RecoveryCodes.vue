<template>
  <div class="two-factor">
    <p class="small">{{ t("twoFactor.recoveryHelp") }}</p>
    <ul dir="ltr">
      <li v-for="code in codes" :key="code">
        <code>{{ code }}</code>
      </li>
    </ul>
    <button type="button" class="button button--flat" @click="save">
      {{ t("buttons.download") }}
    </button>
  </div>
</template>

<script setup lang="ts">
import { name } from "@/utils/constants";
import { useI18n } from "vue-i18n";

const props = defineProps<{ codes: string[]; username: string }>();
const { t } = useI18n();

const save = () => {
  const text = `${name} - ${props.username}\n\n${props.codes.join("\n")}\n`;
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  link.download = `${name} - ${t("twoFactor.recoveryCodes")}.txt`;
  link.click();
  URL.revokeObjectURL(link.href);
};
</script>

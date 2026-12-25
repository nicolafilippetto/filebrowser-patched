<template>
  <div class="two-factor">
    <p class="small">{{ t("twoFactor.scan") }}</p>
    <qrcode-vue :value="uri" :size="180" :margin="2" level="M" />
    <p class="small">{{ t("twoFactor.typeSecret") }}</p>
    <code dir="ltr">{{ secret.match(/.{1,4}/g)?.join(" ") }}</code>
    <p class="small">{{ t("twoFactor.thenType") }}</p>
  </div>
</template>

<script setup lang="ts">
import QrcodeVue from "qrcode.vue";
import { useI18n } from "vue-i18n";

defineProps<{ uri: string; secret: string }>();
const { t } = useI18n();
</script>

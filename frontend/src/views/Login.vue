<template>
  <div id="login" :class="{ recaptcha: recaptcha }">
    <form @submit="submit">
      <img :src="logoURL" alt="File Browser" />
      <h1>{{ name }}</h1>
      <p v-if="reason != null" class="logout-message">
        {{ t(`login.logout_reasons.${reason}`) }}
      </p>
      <div v-if="error !== ''" class="wrong">{{ error }}</div>

      <recovery-codes
        v-if="recoveryCodes.length > 0"
        :codes="recoveryCodes"
        :username="username"
      />
      <template v-else-if="challenge">
        <setup-code
          v-if="challenge.twoFactor === 'setup'"
          :uri="challenge.uri!"
          :secret="challenge.secret!"
        />
        <div v-else class="two-factor">
          <p class="small">{{ t("twoFactor.loginHelp") }}</p>
        </div>
        <input
          ref="codeInput"
          class="input input--block"
          type="text"
          name="code"
          autocapitalize="off"
          autocomplete="one-time-code"
          v-model="code"
          :placeholder="t('twoFactor.code')"
        />
      </template>

      <input
        v-show="!challenge"
        autofocus
        class="input input--block"
        type="text"
        autocapitalize="off"
        v-model="username"
        :placeholder="t('login.username')"
      />
      <input
        v-show="!challenge"
        class="input input--block"
        type="password"
        v-model="password"
        :placeholder="t('login.password')"
      />
      <input
        class="input input--block"
        v-if="createMode && !challenge"
        type="password"
        v-model="passwordConfirm"
        :placeholder="t('login.passwordConfirm')"
      />

      <div v-if="recaptcha" v-show="!challenge" id="recaptcha"></div>
      <input class="button button--block" type="submit" :value="submitLabel" />

      <p @click="restart" v-if="challenge && recoveryCodes.length === 0">
        {{ t("buttons.cancel") }}
      </p>
      <p @click="toggleMode" v-else-if="signup && !challenge">
        {{ createMode ? t("login.loginInstead") : t("login.createAnAccount") }}
      </p>
    </form>
  </div>
</template>

<script setup lang="ts">
import { StatusError } from "@/api/utils";
import * as auth from "@/utils/auth";
import {
  name,
  logoURL,
  recaptcha,
  recaptchaKey,
  signup,
} from "@/utils/constants";
import RecoveryCodes from "@/components/twofactor/RecoveryCodes.vue";
import SetupCode from "@/components/twofactor/SetupCode.vue";
import { computed, inject, nextTick, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useRoute, useRouter } from "vue-router";

// Define refs
const createMode = ref<boolean>(false);
const error = ref<string>("");
const username = ref<string>("");
const password = ref<string>("");
const passwordConfirm = ref<string>("");
// What is missing once the password was accepted.
const challenge = ref<TwoFactorChallenge | null>(null);
const code = ref<string>("");
const codeInput = ref<HTMLInputElement | null>(null);
const recoveryCodes = ref<string[]>([]);

const route = useRoute();
const router = useRouter();
const { t } = useI18n({});
// Define functions
const toggleMode = () => (createMode.value = !createMode.value);

const submitLabel = computed(() => {
  if (recoveryCodes.value.length > 0) return t("twoFactor.saved");
  return createMode.value && !challenge.value
    ? t("login.signup")
    : t("login.submit");
});

const restart = () => {
  challenge.value = null;
  code.value = "";
  error.value = "";
  if (recaptcha) window.grecaptcha.reset();
};

const $showError = inject<IToastError>("$showError")!;

const reason = route.query["logout-reason"] ?? null;

const submit = async (event: Event) => {
  event.preventDefault();
  event.stopPropagation();

  const redirect = (route.query.redirect || "/files/") as string;

  if (recoveryCodes.value.length > 0) {
    router.push({ path: redirect });
    return;
  }

  if (challenge.value) {
    try {
      recoveryCodes.value = await auth.loginWithCode(
        challenge.value.challenge,
        code.value
      );
      error.value = "";
      if (recoveryCodes.value.length === 0) router.push({ path: redirect });
    } catch (e: any) {
      if (!(e instanceof StatusError)) return;
      if (e.status === 401) {
        restart();
        error.value = t("twoFactor.expired");
      } else if (e.status === 403) {
        error.value = t("twoFactor.wrongCode");
      } else if (e.status === 429) {
        error.value = t("errors.tooManyAttempts");
      } else {
        $showError(e);
      }
    } finally {
      code.value = "";
    }
    return;
  }

  let captcha = "";
  if (recaptcha) {
    captcha = window.grecaptcha.getResponse();

    if (captcha === "") {
      error.value = t("login.wrongCredentials");
      return;
    }
  }

  if (createMode.value) {
    if (password.value !== passwordConfirm.value) {
      error.value = t("login.passwordsDontMatch");
      return;
    }
  }

  try {
    if (createMode.value) {
      await auth.signup(username.value, password.value);
    }

    challenge.value = await auth.login(username.value, password.value, captcha);
    error.value = "";
    if (challenge.value) {
      await nextTick();
      codeInput.value?.focus();
      return;
    }
    router.push({ path: redirect });
  } catch (e: any) {
    // console.error(e);
    if (e instanceof StatusError) {
      if (e.status === 409) {
        error.value = t("login.usernameTaken");
      } else if (e.status === 403) {
        error.value = t("login.wrongCredentials");
      } else if (e.status === 429) {
        error.value = t("errors.tooManyAttempts");
      } else if (e.status === 400) {
        const match = e.message.match(/minimum length is (\d+)/);
        if (match) {
          error.value = t("login.passwordTooShort", { min: match[1] });
        } else {
          error.value = e.message;
        }
      } else {
        $showError(e);
      }
    }
  }
};

// Run hooks
onMounted(() => {
  if (!recaptcha) return;

  window.grecaptcha.ready(function () {
    window.grecaptcha.render("recaptcha", {
      sitekey: recaptchaKey,
    });
  });
});
</script>

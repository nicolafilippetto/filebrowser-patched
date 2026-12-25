interface TwoFactorStatus {
  enabled: boolean;
  required: boolean;
  recoveryCodes: number;
}

interface TwoFactorSetup {
  secret: string;
  uri: string;
}

// What a login answers when the password is right but not enough.
interface TwoFactorChallenge extends Partial<TwoFactorSetup> {
  twoFactor: "code" | "setup";
  challenge: string;
}

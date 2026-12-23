export const connectHdc: (keyRoot: string, endpoint: string) => Promise<string>;
export const installHap: (keyRoot: string, target: string, hapPath: string) => Promise<string>;
export const disconnectHdc: () => number;
export const udid: (keyRoot: string, target: string) => Promise<string>;
export const generateKeypair: (keyPath: string, csrPath: string) => Promise<string>;
export const signHap: (
  inputHap: string,
  outputHap: string,
  keyPath: string,
  certPath: string,
  profilePath: string,
) => Promise<string>;
export const hapBundleName: (hapPath: string) => Promise<string>;
export const importP12: (
  p12Path: string,
  password: string,
  keyOut: string,
  certOut: string,
) => Promise<string>;
export const profileExpiry: (profilePath: string) => Promise<string>;
export const installRoute: (hapPath: string, udid: string) => Promise<string>;
export const verifyProfile: (keyPath: string, certPath: string, profilePath: string) => Promise<string>;
export const verifyMaterial: (keyPath: string, certPath: string) => Promise<string>;
export const verifyCandidate: (
  keyPath: string, certPath: string, profilePath: string,
  bundleName: string, udid: string, approvedAclsJson: string,
) => Promise<string>;
export const ideStep: (payload: string) => Promise<string>;
export const serviceAccountJwt: (credentialJson: string) => Promise<string>;
export const oauthStart: (port: number, callbackPath: string, expectedState: string) => void;
export const oauthPoll: () => string;
export const oauthStop: () => number;

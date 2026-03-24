interface CallbackRecord {
  challengeCode: string;
  receivedAt: string;
  payload: unknown;
  signatureVerified: boolean;
  signatureVerifyMessage: string;
}

declare global {
  // eslint-disable-next-line no-var
  var __externalSimStore__: Map<string, CallbackRecord> | undefined;
}

function getStore() {
  if (!globalThis.__externalSimStore__) {
    globalThis.__externalSimStore__ = new Map<string, CallbackRecord>();
  }

  return globalThis.__externalSimStore__;
}

export function saveExternalCallback(
  challengeCode: string,
  payload: unknown,
  signatureVerification?: {
    success: boolean;
    message: string;
  },
): CallbackRecord {
  const record: CallbackRecord = {
    challengeCode,
    receivedAt: new Date().toISOString(),
    payload,
    signatureVerified: signatureVerification?.success ?? false,
    signatureVerifyMessage: signatureVerification?.message ?? "未执行签名验证",
  };

  const store = getStore();
  store.set(challengeCode, record);
  return record;
}

export function getExternalCallback(challengeCode: string): CallbackRecord | null {
  const store = getStore();
  return store.get(challengeCode) ?? null;
}


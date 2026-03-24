import { NextRequest, NextResponse } from "next/server";
import { saveExternalCallback } from "@/lib/external-sim-store";
import { getSigningPublicKey } from "@/lib/signing-keys";
import crypto from "crypto";

interface SignatureVerificationResult {
  success: boolean;
  message: string;
}

async function verifyCallbackSignature(
  challengeCode: string,
  payload: unknown,
): Promise<SignatureVerificationResult> {
  if (!payload || typeof payload !== "object") {
    return { success: false, message: "回调体不是合法 JSON 对象" };
  }

  const signed = (payload as { signed?: unknown }).signed;
  if (!signed || typeof signed !== "object") {
    return { success: false, message: "缺少 signed 字段" };
  }

  const algorithm = String((signed as { algorithm?: unknown }).algorithm || "").trim();
  const encodedPayload = String((signed as { payload?: unknown }).payload || "").trim();
  const encodedSignature = String((signed as { signature?: unknown }).signature || "").trim();
  const callbackPublicKeyPem = String((signed as { publicKeyPem?: unknown }).publicKeyPem || "").trim();

  if (algorithm !== "ed25519") {
    return { success: false, message: `签名算法不支持：${algorithm || "(空)"}` };
  }

  if (!encodedPayload || !encodedSignature) {
    return { success: false, message: "signed.payload 或 signed.signature 缺失" };
  }

  let decodedPayload: unknown;
  try {
    decodedPayload = JSON.parse(Buffer.from(encodedPayload, "base64url").toString("utf8"));
  } catch {
    return { success: false, message: "signed.payload 不是合法的 base64url(JSON)" };
  }

  if (!decodedPayload || typeof decodedPayload !== "object") {
    return { success: false, message: "signed.payload 解码后不是对象" };
  }

  const payloadChallengeCode = String((decodedPayload as { challengeCode?: unknown }).challengeCode || "").trim();
  if (!payloadChallengeCode || payloadChallengeCode !== challengeCode) {
    return { success: false, message: "签名 payload 中的 challengeCode 与回调 challengeCode 不一致" };
  }

  const expectedPublicKeyPem = (await getSigningPublicKey()).trim();
  if (!callbackPublicKeyPem || callbackPublicKeyPem !== expectedPublicKeyPem) {
    return { success: false, message: "signed.publicKeyPem 与系统公钥不一致" };
  }

  try {
    const isValid = crypto.verify(
      null,
      Buffer.from(encodedPayload),
      expectedPublicKeyPem,
      Buffer.from(encodedSignature, "base64url"),
    );

    return {
      success: isValid,
      message: isValid ? "签名验证通过" : "签名验证失败",
    };
  } catch {
    return { success: false, message: "签名格式不合法，无法完成验证" };
  }
}

export async function POST(request: NextRequest) {
  try {
    const payload = await request.json();
    const challengeCode = String(payload?.challengeCode || "").trim();

    if (!challengeCode) {
      return NextResponse.json(
        {
          success: false,
          error: "缺少 challengeCode",
        },
        { status: 400 },
      );
    }

    const signatureVerification = await verifyCallbackSignature(challengeCode, payload);
    const record = saveExternalCallback(challengeCode, payload, signatureVerification);

    return NextResponse.json({
      success: true,
      message: "内置外部系统已收到回调",
      signatureVerified: signatureVerification.success,
      signatureVerifyMessage: signatureVerification.message,
      record,
    });
  } catch {
    return NextResponse.json(
      {
        success: false,
        error: "回调处理失败",
      },
      { status: 500 },
    );
  }
}


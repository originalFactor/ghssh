import { NextResponse } from "next/server";
import { getSigningPublicKey } from "@/lib/signing-keys";

export async function GET() {
  try {
    const publicKeyPem = await getSigningPublicKey();

    return NextResponse.json({
      algorithm: "ed25519",
      publicKeyPem,
      verifyPayloadEncoding: "base64url(JSON)",
      verifySignatureEncoding: "base64url",
      payloadSchema: {
        challengeCode: "string",
        username: "string",
        issuedAt: "ISO-8601 string",
      },
    });
  } catch {
    return NextResponse.json(
      {
        error: "获取公钥失败",
      },
      { status: 500 },
    );
  }
}


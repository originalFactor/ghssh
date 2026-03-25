import dotenv from "dotenv";
import { list, put } from "@vercel/blob";
import crypto from "crypto";

dotenv.config({ path: ".env.local" });
dotenv.config();

const PRIVATE_KEY_BLOB_PATH = "identity-signing/verifier-private.pem";
const PUBLIC_KEY_BLOB_PATH = "identity-signing/verifier-public.pem";

interface SigningKeyPair {
  privateKeyPem: string;
  publicKeyPem: string;
}

interface SignedChallenge {
  algorithm: "ed25519";
  payload: string;
  signature: string;
  publicKeyPem: string;
}

async function readBlobText(pathname: string): Promise<string | null> {
  try {
    const { blobs } = await list({ prefix: pathname, limit: 100 });
    const blob = blobs.find((item) => item.pathname === pathname);

    if (!blob) {
      return null;
    }

    const response = await fetch(blob.downloadUrl ?? blob.url, { cache: "no-store" });
    if (!response.ok) {
      return null;
    }

    return response.text();
  } catch {
    return null;
  }
}

async function writeBlobText(pathname: string, content: string) {
  await put(pathname, content, {
    access: "private",
    addRandomSuffix: false,
    allowOverwrite: true,
    contentType: "text/plain; charset=utf-8",
  });
}

async function getOrCreateBlobSigningKeyPair(): Promise<SigningKeyPair> {
  const [existingPrivateKey, existingPublicKey] = await Promise.all([
    readBlobText(PRIVATE_KEY_BLOB_PATH),
    readBlobText(PUBLIC_KEY_BLOB_PATH),
  ]);

  if (existingPrivateKey && existingPublicKey) {
    return {
      privateKeyPem: existingPrivateKey,
      publicKeyPem: existingPublicKey,
    };
  }

  const generated = crypto.generateKeyPairSync("ed25519", {
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });

  await Promise.all([
    writeBlobText(PRIVATE_KEY_BLOB_PATH, generated.privateKey),
    writeBlobText(PUBLIC_KEY_BLOB_PATH, generated.publicKey),
  ]);

  return {
    privateKeyPem: generated.privateKey,
    publicKeyPem: generated.publicKey,
  };
}

export async function getOrCreateSigningKeyPair(): Promise<SigningKeyPair> {
  return getOrCreateBlobSigningKeyPair();
}

export async function getSigningPublicKey(): Promise<string> {
  const { publicKeyPem } = await getOrCreateSigningKeyPair();
  return publicKeyPem;
}

export async function signExternalChallengeCode(challengeCode: string, username: string): Promise<SignedChallenge> {
  const { privateKeyPem, publicKeyPem } = await getOrCreateSigningKeyPair();
  const payloadObject = {
    challengeCode,
    username,
    issuedAt: new Date().toISOString(),
  };

  const payload = Buffer.from(JSON.stringify(payloadObject)).toString("base64url");
  const signature = crypto.sign(null, Buffer.from(payload), privateKeyPem).toString("base64url");

  return {
    algorithm: "ed25519",
    payload,
    signature,
    publicKeyPem,
  };
}


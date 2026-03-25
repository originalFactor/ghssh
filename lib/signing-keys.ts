import dotenv from "dotenv";
import { get, put } from "@vercel/blob";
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
  const result = await get(pathname, { access: "private" });

  if (!result) {
    return null;
  }

  if (result.statusCode !== 200 || !result.stream) {
    throw new Error(`读取 Blob 失败: ${pathname}, status=${result.statusCode}`);
  }

  const content = await new Response(result.stream).text();
  if (!content) {
    return null;
  }

  return content;
}

async function writeBlobText(pathname: string, content: string) {
  await put(pathname, content, {
    access: "private",
    addRandomSuffix: false,
    allowOverwrite: true,
    contentType: "text/plain; charset=utf-8",
  });
}

function generateSigningKeyPair(): SigningKeyPair {
  const generated = crypto.generateKeyPairSync("ed25519", {
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });

  return {
    privateKeyPem: generated.privateKey,
    publicKeyPem: generated.publicKey,
  };
}

function isValidEd25519KeyPair(privateKeyPem: string, publicKeyPem: string): boolean {
  try {
    const privateKey = crypto.createPrivateKey(privateKeyPem);
    const publicKey = crypto.createPublicKey(publicKeyPem);

    const testPayload = Buffer.from("signing-key-self-check", "utf8");
    const signature = crypto.sign(null, testPayload, privateKey);

    return crypto.verify(null, testPayload, publicKey, signature);
  } catch {
    return false;
  }
}

async function regenerateBlobSigningKeyPair(): Promise<SigningKeyPair> {
  const generated = generateSigningKeyPair();

  await Promise.all([
    writeBlobText(PRIVATE_KEY_BLOB_PATH, generated.privateKeyPem),
    writeBlobText(PUBLIC_KEY_BLOB_PATH, generated.publicKeyPem),
  ]);

  return generated;
}

async function getOrCreateBlobSigningKeyPair(): Promise<SigningKeyPair> {
  let existingPrivateKey: string | null = null;
  let existingPublicKey: string | null = null;

  try {
    [existingPrivateKey, existingPublicKey] = await Promise.all([
      readBlobText(PRIVATE_KEY_BLOB_PATH),
      readBlobText(PUBLIC_KEY_BLOB_PATH),
    ]);
  } catch {
    return regenerateBlobSigningKeyPair();
  }

  if (existingPrivateKey && existingPublicKey) {
    if (isValidEd25519KeyPair(existingPrivateKey, existingPublicKey)) {
      return {
        privateKeyPem: existingPrivateKey,
        publicKeyPem: existingPublicKey,
      };
    }

    return regenerateBlobSigningKeyPair();
  }

  if (existingPrivateKey || existingPublicKey) {
    return regenerateBlobSigningKeyPair();
  }

  return regenerateBlobSigningKeyPair();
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

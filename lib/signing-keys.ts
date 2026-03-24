import { list, put } from "@vercel/blob";
import crypto from "crypto";
import { mkdir, readFile, writeFile } from "fs/promises";
import { homedir } from "os";
import path from "path";

const PRIVATE_KEY_BLOB_PATH = "identity-signing/verifier-private.pem";
const PUBLIC_KEY_BLOB_PATH = "identity-signing/verifier-public.pem";
const LOCAL_KEY_DIR = path.join(homedir(), ".lspit-verify-sim");
const LOCAL_PRIVATE_KEY_PATH = path.join(LOCAL_KEY_DIR, "verifier-private.pem");
const LOCAL_PUBLIC_KEY_PATH = path.join(LOCAL_KEY_DIR, "verifier-public.pem");

function getBlobToken(): string | null {
  const token = process.env.BLOB_READ_WRITE_TOKEN?.trim() || process.env.BLOB_TOKEN?.trim();
  return token && token.length > 0 ? token : null;
}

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
  const { blobs } = await list({ prefix: pathname, limit: 1 });
  const blob = blobs.find((item) => item.pathname === pathname) ?? blobs[0];

  if (!blob) {
    return null;
  }

  const response = await fetch(blob.url, { cache: "no-store" });
  if (!response.ok) {
    throw new Error(`读取 Blob 失败: ${pathname}`);
  }

  return response.text();
}

async function readLocalText(filePath: string): Promise<string | null> {
  try {
    return await readFile(filePath, "utf8");
  } catch {
    return null;
  }
}

async function writeLocalText(filePath: string, content: string) {
  await mkdir(LOCAL_KEY_DIR, { recursive: true });
  await writeFile(filePath, content, "utf8");
}

async function writeBlobText(pathname: string, content: string) {
  await put(pathname, content, {
    access: "public",
    addRandomSuffix: false,
    contentType: "text/plain; charset=utf-8",
  });
}

function getBlobEncryptionKey(): Buffer {
  const token = getBlobToken();
  if (!token) {
    throw new Error("缺少 BLOB_READ_WRITE_TOKEN");
  }

  return crypto.createHash("sha256").update(token).digest();
}

function encryptPrivateKey(privateKeyPem: string): string {
  const key = getBlobEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(privateKeyPem, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  return JSON.stringify({
    v: 1,
    alg: "aes-256-gcm",
    iv: iv.toString("base64url"),
    tag: tag.toString("base64url"),
    ciphertext: ciphertext.toString("base64url"),
  });
}

function decryptPrivateKey(encryptedPayload: string): string {
  const parsed = JSON.parse(encryptedPayload) as {
    v: number;
    alg: string;
    iv: string;
    tag: string;
    ciphertext: string;
  };

  if (parsed.v !== 1 || parsed.alg !== "aes-256-gcm") {
    throw new Error("不支持的私钥加密格式");
  }

  const key = getBlobEncryptionKey();
  const iv = Buffer.from(parsed.iv, "base64url");
  const tag = Buffer.from(parsed.tag, "base64url");
  const ciphertext = Buffer.from(parsed.ciphertext, "base64url");

  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return plaintext.toString("utf8");
}

async function getOrCreateLocalSigningKeyPair(): Promise<SigningKeyPair> {
  const [existingPrivateKey, existingPublicKey] = await Promise.all([
    readLocalText(LOCAL_PRIVATE_KEY_PATH),
    readLocalText(LOCAL_PUBLIC_KEY_PATH),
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
    writeLocalText(LOCAL_PRIVATE_KEY_PATH, generated.privateKey),
    writeLocalText(LOCAL_PUBLIC_KEY_PATH, generated.publicKey),
  ]);

  return {
    privateKeyPem: generated.privateKey,
    publicKeyPem: generated.publicKey,
  };
}

async function getOrCreateBlobSigningKeyPair(): Promise<SigningKeyPair> {
  const [encryptedPrivateKey, existingPublicKey] = await Promise.all([
    readBlobText(PRIVATE_KEY_BLOB_PATH),
    readBlobText(PUBLIC_KEY_BLOB_PATH),
  ]);

  if (encryptedPrivateKey && existingPublicKey) {
    return {
      privateKeyPem: decryptPrivateKey(encryptedPrivateKey),
      publicKeyPem: existingPublicKey,
    };
  }

  const generated = crypto.generateKeyPairSync("ed25519", {
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });

  await Promise.all([
    writeBlobText(PRIVATE_KEY_BLOB_PATH, encryptPrivateKey(generated.privateKey)),
    writeBlobText(PUBLIC_KEY_BLOB_PATH, generated.publicKey),
  ]);

  return {
    privateKeyPem: generated.privateKey,
    publicKeyPem: generated.publicKey,
  };
}

export async function getOrCreateSigningKeyPair(): Promise<SigningKeyPair> {
  const blobToken = getBlobToken();

  if (!blobToken) {
    return getOrCreateLocalSigningKeyPair();
  }

  try {
    return await getOrCreateBlobSigningKeyPair();
  } catch {
    // Blob 不可用（token 无效/权限不足/网络失败）时，自动降级到本地密钥
    return getOrCreateLocalSigningKeyPair();
  }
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


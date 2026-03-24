import Link from "next/link";
import { getSigningPublicKey } from "@/lib/signing-keys";

export const dynamic = "force-dynamic";

export default async function IntegrationPage() {
  let publicKeyPem = "公钥加载失败";

  try {
    publicKeyPem = await getSigningPublicKey();
  } catch {
    // 保持页面可用
  }

  return (
    <main className="min-h-screen py-12 px-4">
      <div className="max-w-4xl mx-auto space-y-8">
        <header className="space-y-3">
          <h1 className="text-3xl font-bold">外部系统回调集成说明</h1>
          <p className="text-muted-foreground">
            本页提供服务端签名公钥与 API 交互协议。外部系统可验证回调中签名，确保 challengecode 确实来自本系统。
          </p>
          <Link href="/" className="text-sm underline underline-offset-4">
            返回验证页面
          </Link>
        </header>

        <section className="space-y-3">
          <h2 className="text-xl font-semibold">1) 签名公钥（Ed25519）</h2>
          <pre className="rounded-md border bg-muted p-4 text-xs overflow-x-auto whitespace-pre-wrap">
            <code>{publicKeyPem}</code>
          </pre>
          <p className="text-sm text-muted-foreground">
            机器读取可用接口：<code>/api/public-key</code>
          </p>
        </section>

        <section className="space-y-3">
          <h2 className="text-xl font-semibold">2) 外部系统发起方式</h2>
          <p className="text-sm">将用户引导至本系统并携带 query params：</p>
          <pre className="rounded-md border bg-muted p-4 text-xs overflow-x-auto">
            <code>{`GET /?challengecode=abc123&callback=https%3A%2F%2Fext.example.com%2Fapi%2Fverify-callback&redirect=https%3A%2F%2Fext.example.com%2Fverify-result`}</code>
          </pre>
          <ul className="list-disc pl-5 text-sm text-muted-foreground space-y-1">
            <li>challengecode：外部系统生成的挑战码</li>
            <li>callback：本系统验证成功后 POST 回调地址</li>
            <li>redirect：回调完成后，浏览器重定向目标地址（自动附加 challengecode）</li>
          </ul>
        </section>

        <section className="space-y-3">
          <h2 className="text-xl font-semibold">3) 回调请求格式（本系统 -&gt; 外部系统）</h2>
          <pre className="rounded-md border bg-muted p-4 text-xs overflow-x-auto whitespace-pre-wrap">
            <code>{`POST callback
Content-Type: application/json

{
  "challengeCode": "abc123",
  "verified": true,
  "verifier": {
    "username": "octocat",
    "keyId": 123456,
    "keyType": "RSA",
    "totalKeys": 3
  },
  "signed": {
    "algorithm": "ed25519",
    "payload": "<base64url(JSON)>",
    "signature": "<base64url(signature)>",
    "publicKeyPem": "-----BEGIN PUBLIC KEY-----..."
  }
}`}</code>
          </pre>
        </section>

        <section className="space-y-3">
          <h2 className="text-xl font-semibold">4) 签名校验规则</h2>
          <ul className="list-disc pl-5 text-sm text-muted-foreground space-y-1">
            <li>签名算法：Ed25519</li>
            <li>签名原文：signed.payload（字符串本身）</li>
            <li>payload 解码：base64url 解码后得到 JSON，字段含 challengeCode / username / issuedAt</li>
          </ul>
        </section>
      </div>
    </main>
  );
}


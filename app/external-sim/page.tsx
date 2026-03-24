"use client";

import Link from "next/link";
import { useMemo, useState } from "react";

function generateChallengeCode() {
  return `sim-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

export default function ExternalSimPage() {
  const [challengeCode, setChallengeCode] = useState(generateChallengeCode());

  const launchUrl = useMemo(() => {
    if (typeof window === "undefined") {
      return "";
    }

    const origin = window.location.origin;
    const callback = `${origin}/api/external-sim/callback`;
    const redirect = `${origin}/external-sim/result`;

    const params = new URLSearchParams({
      challengecode: challengeCode,
      callback,
      redirect,
    });

    return `${origin}/?${params.toString()}`;
  }, [challengeCode]);

  return (
    <main className="min-h-screen py-12 px-4">
      <div className="max-w-3xl mx-auto space-y-6">
        <header className="space-y-2">
          <h1 className="text-3xl font-bold">内置外部系统（体验版）</h1>
          <p className="text-muted-foreground text-sm">
            用于模拟第三方系统发起 challengecode、接收回调、查看重定向结果。
          </p>
          <Link href="/" className="text-sm underline underline-offset-4">
            返回验证首页
          </Link>
        </header>

        <section className="rounded-lg border p-4 space-y-4">
          <div>
            <p className="text-sm font-medium mb-2">challengecode</p>
            <div className="font-mono text-xs rounded bg-muted p-2 break-all">{challengeCode}</div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              className="inline-flex items-center rounded-md border px-3 py-1.5 text-sm"
              onClick={() => setChallengeCode(generateChallengeCode())}
            >
              重新生成 challengecode
            </button>
            <button
              type="button"
              className="inline-flex items-center rounded-md border px-3 py-1.5 text-sm"
              onClick={() => {
                if (launchUrl) window.location.assign(launchUrl);
              }}
            >
              进入验证流程
            </button>
          </div>

          <div>
            <p className="text-sm font-medium mb-2">调起地址</p>
            <pre className="rounded bg-muted p-3 text-xs overflow-x-auto break-all whitespace-pre-wrap">
              <code>{launchUrl || "浏览器环境下自动生成"}</code>
            </pre>
          </div>
        </section>
      </div>
    </main>
  );
}


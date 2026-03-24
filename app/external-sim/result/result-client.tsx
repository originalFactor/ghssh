"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "next/navigation";

interface SimResult {
  success: boolean;
  challengeCode: string;
  found: boolean;
  record: {
    challengeCode: string;
    receivedAt: string;
    payload: unknown;
    signatureVerified: boolean;
    signatureVerifyMessage: string;
  } | null;
}

export function ExternalSimResultClient() {
  const searchParams = useSearchParams();
  const challengeCode = useMemo(() => (searchParams.get("challengecode") || "").trim(), [searchParams]);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<SimResult | null>(null);

  useEffect(() => {
    if (!challengeCode) {
      setResult(null);
      return;
    }

    const run = async () => {
      setLoading(true);
      try {
        const response = await fetch(`/api/external-sim/result?challengecode=${encodeURIComponent(challengeCode)}`);
        const data = (await response.json()) as SimResult;
        setResult(data);
      } finally {
        setLoading(false);
      }
    };

    run();
  }, [challengeCode]);

  return (
    <main className="min-h-screen py-12 px-4">
      <div className="max-w-3xl mx-auto space-y-6">
        <header className="space-y-2">
          <h1 className="text-3xl font-bold">内置外部系统：验证结果</h1>
          <p className="text-muted-foreground text-sm">该页面模拟第三方业务系统在重定向后读取 challengecode 并查询回调数据。</p>
          <div className="flex gap-3 text-sm">
            <Link href="/external-sim" className="underline underline-offset-4">
              返回外部系统入口
            </Link>
            <Link href="/" className="underline underline-offset-4">
              返回验证首页
            </Link>
          </div>
        </header>

        <section className="rounded-lg border p-4 space-y-3">
          <div>
            <p className="text-sm font-medium">challengecode</p>
            <div className="mt-1 font-mono text-xs rounded bg-muted p-2 break-all">{challengeCode || "（空）"}</div>
          </div>

          {loading && <p className="text-sm text-muted-foreground">正在查询回调结果...</p>}

          {!loading && result && (
            <div className="space-y-2 text-sm">
              <p>是否收到回调：{result.found ? "是" : "否"}</p>
              {result.record && (
                <>
                  <p>回调时间：{result.record.receivedAt}</p>
                  <p>
                    签名验证：
                    <span className={result.record.signatureVerified ? "text-green-600" : "text-red-600"}>
                      {result.record.signatureVerified ? "通过" : "失败"}
                    </span>
                  </p>
                  <p className="text-muted-foreground">验证说明：{result.record.signatureVerifyMessage}</p>
                  <pre className="rounded bg-muted p-3 text-xs overflow-x-auto whitespace-pre-wrap break-all">
                    <code>{JSON.stringify(result.record.payload, null, 2)}</code>
                  </pre>
                </>
              )}
            </div>
          )}
        </section>
      </div>
    </main>
  );
}


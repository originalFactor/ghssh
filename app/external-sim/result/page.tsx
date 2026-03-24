import { Suspense } from "react";
import { ExternalSimResultClient } from "./result-client";

export default function ExternalSimResultPage() {
  return (
    <Suspense fallback={null}>
      <ExternalSimResultClient />
    </Suspense>
  );
}


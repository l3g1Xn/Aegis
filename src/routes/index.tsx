import { createFileRoute } from "@tanstack/react-router";
import { AegisApp } from "@/components/aegis-app";

export const Route = createFileRoute("/")({ component: Home });

function Home() {
  return <AegisApp />;
}

import { GuidedSingleFlowPage } from "./guided-single-flow-page";
import { LoginGate } from "./login-gate";

export default function Home() {
  return (
    <LoginGate>
      <GuidedSingleFlowPage />
    </LoginGate>
  );
}

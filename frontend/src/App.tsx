import { Navigate, Route, Routes } from "react-router-dom";

import { AuthPage } from "./pages/AuthPage";
import { VaultPage } from "./pages/VaultPage";

export function App() {
  return (
    <Routes>
      <Route path="/" element={<AuthPage mode="login" />} />
      <Route path="/signup" element={<AuthPage mode="signup" />} />
      <Route path="/vault" element={<VaultPage />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

import React, { lazy, Suspense } from "react";
import ReactDOM from "react-dom/client";
import "./theme.css";

const isLoginRoute = window.location.pathname.replace(/\/+$/, "") === "/login";
const LoginPage = lazy(() => import("./LoginPage"));
const Dashboard = lazy(() => import("./App"));
const RootPage = isLoginRoute ? LoginPage : Dashboard;

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <Suspense fallback={<div style={{ minHeight: "100vh", backgroundColor: "var(--bg-primary)" }} />}>
      <RootPage />
    </Suspense>
  </React.StrictMode>,
);

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { LandingPage } from "./components/landing/landing-page";
import "./styles.css";

const root = document.getElementById("root");
if (!root) throw new Error("Missing #root");

createRoot(root).render(
  <StrictMode>
    <LandingPage />
  </StrictMode>,
);

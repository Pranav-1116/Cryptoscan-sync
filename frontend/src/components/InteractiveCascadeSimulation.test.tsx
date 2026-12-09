import { describe, expect, it } from "vitest";
import { fireEvent, screen, within } from "@testing-library/react";
import { renderWithProviders } from "../test/render";
import InteractiveCascadeSimulation from "./InteractiveCascadeSimulation";

describe("InteractiveCascadeSimulation — scenario & cascade engine", () => {
  it("renders scenario options, cascade blueprint and six-BOM re-projection bars", () => {
    renderWithProviders(<InteractiveCascadeSimulation />);
    
    // Header & stats
    expect(screen.getByText(/Scenario: Rotate Frankfurt HSM Fleet/)).toBeInTheDocument();
    expect(screen.getByText("COMPONENTS IN REACH")).toBeInTheDocument();
    expect(screen.getByText("TIER-0 CRITICAL")).toBeInTheDocument();
    expect(screen.getByText("IDENTIFIED CONFLICTS")).toBeInTheDocument();

    // Blueprint columns
    expect(screen.getByText("CHANGE ORIGIN")).toBeInTheDocument();
    expect(screen.getByText("DIRECT CONSUMERS")).toBeInTheDocument();
    expect(screen.getByText("APPLICATIONS")).toBeInTheDocument();
    expect(screen.getByText("DOWNSTREAM")).toBeInTheDocument();

    // Six BOM re-projections
    expect(screen.getByText(/CBOM ·/)).toBeInTheDocument();
    expect(screen.getByText(/SBOM ·/)).toBeInTheDocument();
    expect(screen.getByText(/HBOM ·/)).toBeInTheDocument();
    expect(screen.getByText(/NBOM ·/)).toBeInTheDocument();
    expect(screen.getByText(/VBOM ·/)).toBeInTheDocument();
  });

  it("switches scenarios and updates the target scope", () => {
    renderWithProviders(<InteractiveCascadeSimulation />);
    
    // Select PKI Root scenario
    const pkiScenario = screen.getByRole("button", { name: /Re-issue PKI Root & Sub-CAs with ML-DSA-65/ });
    fireEvent.click(pkiScenario);

    expect(screen.getByText(/Scenario: Re-issue PKI Root & Sub-CAs with ML-DSA-65/)).toBeInTheDocument();
    expect(screen.getByText(/Internal Enterprise PKI \(12 CAs\)/)).toBeInTheDocument();
  });

  it("selects a cascade node and updates the consequence inspector with propagation path", () => {
    renderWithProviders(<InteractiveCascadeSimulation />);

    // Click Core Ledger DB
    const ledgerNode = screen.getByText("Core Ledger DB");
    fireEvent.click(ledgerNode);

    // Inspector reflects selection
    const inspector = screen.getByText("Consequence Inspector").closest(".panel")!;
    expect(within(inspector).getAllByText("Core Ledger DB").length).toBeGreaterThan(0);
    expect(within(inspector).getByText(/PROPAGATION PATH/)).toBeInTheDocument();
  });

  it("steps through simulation execution stages and updates execution log", () => {
    renderWithProviders(<InteractiveCascadeSimulation />);

    const stepBtn = screen.getByRole("button", { name: /Step \(/ });
    fireEvent.click(stepBtn);

    expect(screen.getByText("SIMULATION EXECUTION LOG")).toBeInTheDocument();
    expect(screen.getByText(/Scope initialized/)).toBeInTheDocument();
  });

  it("shows quarantined run history with failed runs kept honest", () => {
    renderWithProviders(<InteractiveCascadeSimulation />);

    expect(screen.getByText("Quarantined Simulation Runs")).toBeInTheDocument();
    expect(screen.getByText("S-22")).toBeInTheDocument();
    expect(screen.getByText("S-19")).toBeInTheDocument();
    expect(screen.getByText("FAILED")).toBeInTheDocument();
    expect(screen.getByText(/\* A failed run is stored and shown explicitly as failed — never fabricated as zero impact\./)).toBeInTheDocument();
  });
});

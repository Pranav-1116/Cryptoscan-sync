/* System-wise migration simulation: one business system's stack from the TechBOM and the
 * twin, then one algorithm change with every required update and its migration / 24/7 impact. */
import { describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { renderWithProviders } from "../test/render";
import { mockFetch } from "../test/setup";
import SystemMigrationSimulation, { fmtBytes } from "./SystemMigrationSimulation";
import Simulation from "../pages/Simulation";
// produced by agility.system_migration_simulation on the captured Meridian estate
// (services/agility/tests/fixtures/meridian_estate.json.gz)
import fixtures from "../test/fixtures/systemMigrationSimulation.json";

const URL = "/api/v1/estate/evidence/simulation/system-change";

function backend() {
  return mockFetch({
    [URL]: (_url: string, init?: RequestInit) => {
      if (init?.method !== "POST") return fixtures.overview;
      const body = JSON.parse(String(init.body));
      if (body.system === "Internet Banking") return body.from_algo ? fixtures.ibank_rsa_to_mldsa : fixtures.ibank_stack;
      return fixtures.swift_stack;
    },
  });
}

const posts = (spy: ReturnType<typeof mockFetch>) =>
  spy.mock.calls.filter(([url, init]) => String(url).includes(URL) && (init as RequestInit | undefined)?.method === "POST")
    .map(([, init]) => JSON.parse(String((init as RequestInit).body)));

const last = <T,>(rows: T[]): T => rows[rows.length - 1];

async function openInternetBanking() {
  const picker = await screen.findByRole("group", { name: "Business systems" });
  fireEvent.click(within(picker).getByRole("button", { name: /Internet Banking/ }));
  await screen.findByRole("table", { name: "Servers" });
  await screen.findByText("Customer Authentication (OIDC)");
}

describe("System-wise migration simulation", () => {
  it("lists every business system and shows the selected system's whole stack", async () => {
    const spy = backend();
    renderWithProviders(<SystemMigrationSimulation />);
    const picker = await screen.findByRole("group", { name: "Business systems" });
    expect(within(picker).getAllByRole("button").map((b) => b.textContent?.split(/\d/)[0])).toEqual(
      expect.arrayContaining([expect.stringContaining("SWIFT Gateway"), expect.stringContaining("Core Banking")]));
    await openInternetBanking();
    expect(last(posts(spy))).toEqual({ system: "Internet Banking" });
    // servers with the agents' live sample
    const servers = screen.getByRole("table", { name: "Servers" });
    expect(within(servers).getByText("internet-banking")).toBeInTheDocument();
    expect(within(servers).getByText(/CPU 32.75%/)).toBeInTheDocument();
    // each application with its software, certificates and the algorithms it uses
    expect(screen.getByText("Internet Banking Web")).toBeInTheDocument();
    expect(screen.getAllByRole("table", { name: "Crypto in use" }).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/OpenSSL 3.3.2/).length).toBeGreaterThan(0);
    // changes worth simulating come from the system's own algorithms
    expect(screen.getByRole("button", { name: "Simulate RSA → ML-DSA-65" })).toBeInTheDocument();
  });

  it("runs RSA → ML-DSA-65 and shows updates by category and the 24/7 impact", async () => {
    const spy = backend();
    renderWithProviders(<SystemMigrationSimulation />);
    await openInternetBanking();
    fireEvent.click(screen.getByRole("button", { name: "Simulate RSA → ML-DSA-65" }));
    const result = await screen.findByLabelText("Simulation result");
    expect(last(posts(spy))).toEqual({ system: "Internet Banking", from_algo: "RSA", to_algo: "ML-DSA-65", companions: true });
    expect(within(result).getByText("Blocked until the blockers are cleared")).toBeInTheDocument();

    // required updates: the five categories, software first with the libraries to upgrade
    const cats = within(result).getByRole("tablist", { name: "Update categories" });
    expect(within(cats).getAllByRole("tab").map((t) => t.textContent?.split(" ")[0])).toEqual(
      ["Dependencies", "Software", "Hardware", "Network", "Vendors"]);
    fireEvent.click(within(cats).getByRole("tab", { name: /Software/ }));
    const software = within(result).getByRole("table", { name: "software updates" });
    expect(within(software).getByText("OpenSSL 3.3.2")).toBeInTheDocument();
    expect(within(software).getAllByText(/OpenSSL 3.5 or later/).length).toBeGreaterThan(0);
    fireEvent.click(within(cats).getByRole("tab", { name: /Vendors/ }));
    expect(within(result).getByRole("table", { name: "vendors updates" })).toBeInTheDocument();

    // impact: problems by phase, and figures today / during / after with their basis
    fireEvent.click(within(result).getByRole("tab", { name: /Impact/ }));
    expect(within(result).getByText(/token no longer fits in a cookie/)).toBeInTheDocument();
    expect(within(result).getByText(/public browsers cannot validate/)).toBeInTheDocument();
    const web = within(result).getByRole("table", { name: "Internet Banking Web impact" });
    expect(within(web).getByText("bytes per full TLS handshake")).toBeInTheDocument();
    expect(within(web).getAllByText("REFERENCE").length).toBeGreaterThan(0);
    expect(within(web).getAllByText("MODELLED").length).toBeGreaterThan(0);

    // the crypto that changes, use by use
    fireEvent.click(within(result).getByRole("tab", { name: /Crypto changes/ }));
    expect(within(result).getAllByText("→ ML-DSA-65").length).toBeGreaterThan(0);
    // assumptions are printed
    expect(within(result).getByText("Assumptions and limits")).toBeInTheDocument();
  });

  it("sends the chosen pair and the companion switch from the form", async () => {
    const spy = backend();
    renderWithProviders(<SystemMigrationSimulation />);
    await openInternetBanking();
    fireEvent.change(screen.getByLabelText("Change from"), { target: { value: "RSA" } });
    fireEvent.change(screen.getByLabelText("Change to"), { target: { value: "ML-KEM-768" } });
    fireEvent.click(screen.getByLabelText("Include companion change"));
    fireEvent.click(screen.getByRole("button", { name: "Run simulation" }));
    await waitFor(() => expect(last(posts(spy))).toEqual(
      { system: "Internet Banking", from_algo: "RSA", to_algo: "ML-KEM-768", companions: false }));
  });

  it("is the default view of the Simulation page", async () => {
    backend();
    renderWithProviders(<Simulation />, { route: "/simulation" });
    const views = await screen.findByRole("tablist", { name: "Simulation views" });
    expect(within(views).getByRole("tab", { name: "By system" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByRole("group", { name: "Business systems" })).toBeInTheDocument();
  });

  it("formats byte figures", () => {
    expect(fmtBytes(512)).toBe("512 B");
    expect(fmtBytes(2_234_402_250_000)).toBe("2.2 TB");
    expect(fmtBytes(null)).toBe("—");
  });
});

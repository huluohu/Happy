import { describe, expect, it } from "vitest";
import { flushPromises, mount } from "@vue/test-utils";
import { i18n } from "../../../src/app/i18n";
import AppDialog from "../../../src/components/ui/AppDialog.vue";
import AppSwitch from "../../../src/components/ui/AppSwitch.vue";
import AppTable from "../../../src/components/ui/AppTable.vue";

// What the reader sees of a dialog lives at the end of the document, outside
// the page that opened it.
const dialog = () => document.body.querySelector('[role="dialog"]');

describe("a dialog", () => {
  it("is named, says what it is for, and holds the page's form", async () => {
    // The dialog is carried to the end of the document once the page has mounted.
    const opened = mount(AppDialog, {
      props: {
        open: true,
        title: "新建端口转发",
        description: "把一个端口的连接转到另一个地址。",
        close: "关闭",
      },
      slots: { default: '<input aria-label="名称" />' },
      global: { plugins: [i18n] },
      attachTo: document.body,
    });
    await flushPromises();
    const element = dialog();
    expect(element?.getAttribute("aria-modal")).toBe("true");
    const title = document.body.querySelector(
      `#${element?.getAttribute("aria-labelledby")}`,
    );
    const description = document.body.querySelector(
      `#${element?.getAttribute("aria-describedby")}`,
    );
    expect(title?.textContent?.trim()).toBe("新建端口转发");
    expect(description?.textContent?.trim()).toBe(
      "把一个端口的连接转到另一个地址。",
    );
    expect(document.body.querySelector('[role="dialog"] input')).not.toBeNull();
    const close = document.body.querySelector<HTMLButtonElement>(
      '[role="dialog"] button[aria-label="关闭"]',
    );
    expect(close).not.toBeNull();
    close?.click();
    expect(opened.emitted("update:open")).toEqual([[false]]);
    opened.unmount();
    expect(dialog()).toBeNull();
  });

  it("is not there while closed, and cannot be closed while busy", async () => {
    const closed = mount(AppDialog, {
      props: { open: false, title: "编辑" },
      slots: { default: "<p>内容</p>" },
      global: { plugins: [i18n] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(dialog()).toBeNull();
    closed.unmount();
    const busy = mount(AppDialog, {
      props: { open: true, title: "编辑", busy: true },
      slots: { default: "<p>内容</p>" },
      global: { plugins: [i18n] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(
      document.body.querySelector<HTMLButtonElement>(
        '[role="dialog"] button[aria-label]',
      )?.disabled,
    ).toBe(true);
    busy.unmount();
  });
});

describe("a switch", () => {
  it("reads as on or off, is named for what it switches, and asks for the other state", async () => {
    const off = mount(AppSwitch, {
      props: { modelValue: false, label: "启用 web" },
    });
    const control = off.get('[role="switch"]');
    expect(control.attributes("aria-checked")).toBe("false");
    expect(control.attributes("aria-label")).toBe("启用 web");
    await control.trigger("click");
    expect(off.emitted("update:modelValue")).toEqual([[true]]);
    const on = mount(AppSwitch, {
      props: { modelValue: true, label: "启用 web" },
    });
    expect(on.get('[role="switch"]').attributes("aria-checked")).toBe("true");
  });

  it("waits while the change is on its way, and stays put when it may not change", () => {
    const busy = mount(AppSwitch, {
      props: { modelValue: true, label: "启用 web", busy: true },
    });
    expect(busy.get('[role="switch"]').attributes("disabled")).toBeDefined();
    expect(busy.get('[role="switch"]').attributes("aria-busy")).toBe("true");
    const locked = mount(AppSwitch, {
      props: { modelValue: true, label: "启用 web", disabled: true },
    });
    expect(locked.get('[role="switch"]').attributes("disabled")).toBeDefined();
  });
});

describe("a table the reader can sort", () => {
  const rows = [
    { name: "web", port: 8080 },
    { name: "api", port: 9443 },
    { name: "relay", port: 18110 },
  ];
  const columns = [
    { key: "name", label: "名称" },
    { key: "port", label: "端口" },
  ];
  const names = (wrapper: ReturnType<typeof mount>) =>
    wrapper.findAll("tbody tr td:first-child").map((cell) => cell.text());
  const header = (wrapper: ReturnType<typeof mount>, label: string) =>
    wrapper
      .findAll("thead button")
      .find((button) => button.text().startsWith(label));

  it("keeps the page's order until a header is pressed", () => {
    const plain = mount(AppTable, {
      props: { label: "转发", columns, rows },
    });
    expect(names(plain)).toEqual(["web", "api", "relay"]);
    expect(plain.findAll("thead button")).toHaveLength(0);
  });

  it("sorts ascending, then descending, then back to the page's order", async () => {
    const table = mount(AppTable, {
      props: { label: "转发", columns, rows, sortable: ["name", "port"] },
    });
    const nameHeader = () => table.get("thead th:nth-child(1)");
    expect(nameHeader().attributes("aria-sort")).toBe("none");
    await header(table, "名称")!.trigger("click");
    expect(nameHeader().attributes("aria-sort")).toBe("ascending");
    expect(names(table)).toEqual(["api", "relay", "web"]);
    await header(table, "名称")!.trigger("click");
    expect(nameHeader().attributes("aria-sort")).toBe("descending");
    expect(names(table)).toEqual(["web", "relay", "api"]);
    // Ports: web 8080, api 9443, relay 18110.
    await header(table, "端口")!.trigger("click");
    expect(names(table)).toEqual(["web", "api", "relay"]);
    expect(table.get("thead th:nth-child(2)").attributes("aria-sort")).toBe(
      "ascending",
    );
    expect(nameHeader().attributes("aria-sort")).toBe("none");
    await header(table, "端口")!.trigger("click");
    expect(names(table)).toEqual(["relay", "api", "web"]);
    await header(table, "端口")!.trigger("click");
    expect(names(table)).toEqual(["web", "api", "relay"]);
  });
});

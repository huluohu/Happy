import { describe, expect, it } from "vitest";
import { h } from "vue";
import { flushPromises } from "@vue/test-utils";
import AuthLayout from "../../../src/components/layout/AuthLayout.vue";
import { render, signedInFetch } from "../../support/harness";

describe("the page of setup, sign-in and recovery", () => {
  it("has the brand, the language, the title and the instance", async () => {
    signedInFetch();
    const { wrapper } = await render(
      {
        render: () =>
          h(
            AuthLayout,
            {
              overline: "首次使用",
              title: "初始化设置",
              lead: "创建管理员账号。",
            },
            { default: () => h("p", {}, "表单在这里") },
          ),
      },
      "/setup",
    );
    await flushPromises();
    expect(wrapper.get("h1").text()).toBe("初始化设置");
    expect(wrapper.text()).toContain("创建管理员账号。");
    expect(wrapper.text()).toContain("首次使用");
    expect(wrapper.text()).toContain("表单在这里");
    expect(wrapper.text()).toContain("Happy");
    expect(wrapper.text()).toContain("大喜");
    expect(wrapper.get("select").attributes("aria-label")).toBe("语言");
    expect(wrapper.text()).toContain(`Happy · ${window.location.host}`);
  });
});

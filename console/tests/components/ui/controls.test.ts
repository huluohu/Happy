import { describe, expect, it } from "vitest";
import { h, ref } from "vue";
import { mount } from "@vue/test-utils";
import { routesAt } from "../../support/harness";
import AppAlert from "../../../src/components/ui/AppAlert.vue";
import AppButton from "../../../src/components/ui/AppButton.vue";
import AppCard from "../../../src/components/ui/AppCard.vue";
import AppCheckbox from "../../../src/components/ui/AppCheckbox.vue";
import AppField from "../../../src/components/ui/AppField.vue";
import AppIcon from "../../../src/components/ui/AppIcon.vue";
import AppIconButton from "../../../src/components/ui/AppIconButton.vue";
import AppInput from "../../../src/components/ui/AppInput.vue";
import AppSelect from "../../../src/components/ui/AppSelect.vue";

describe("a button", () => {
  it("is a button, and does nothing by default", () => {
    const button = mount(AppButton, { slots: { default: "保存" } });
    expect(button.get("button").attributes("type")).toBe("button");
    expect(button.get("button").text()).toBe("保存");
  });

  it("submits, and says when it is busy and cannot be pressed again", async () => {
    const button = mount(AppButton, {
      props: { type: "submit" },
      slots: { default: "登录" },
    });
    expect(button.get("button").attributes("type")).toBe("submit");
    await button.setProps({ loading: true });
    expect(button.get("button").attributes("disabled")).toBeDefined();
    expect(button.get("button").attributes("aria-busy")).toBe("true");
    expect(button.get("svg").attributes("aria-hidden")).toBe("true");
  });

  it("is a link when it has somewhere to go", async () => {
    const router = await routesAt("/");
    const link = mount(AppButton, {
      props: { to: "/overview" },
      slots: { default: "回到总览" },
      global: { plugins: [router] },
    });
    expect(link.find("button").exists()).toBe(false);
    expect(link.get("a").attributes("href")).toBe("/overview");
    expect(link.get("a").text()).toBe("回到总览");
  });
});

describe("an icon button", () => {
  it("is named for what it does, and its icon is decoration", () => {
    const button = mount(AppIconButton, {
      props: { label: "显示密码" },
      slots: { default: () => h(AppIcon, { name: "eye" }) },
    });
    expect(button.get("button").attributes("aria-label")).toBe("显示密码");
    expect(button.get("svg").attributes("aria-hidden")).toBe("true");
  });
});

describe("a field", () => {
  const setup = (props: Record<string, unknown> = {}) =>
    mount(AppField, {
      props: { label: "密码", ...props },
      slots: {
        default: ({
          id,
          describedBy,
          invalid,
        }: {
          id: string;
          describedBy?: string;
          invalid?: boolean;
        }) => h(AppInput, { id, describedBy, invalid }),
      },
    });

  it("names its control", () => {
    const field = setup();
    expect(field.get("label").attributes("for")).toBe(
      field.get("input").attributes("id"),
    );
    expect(field.get("label").text()).toBe("密码");
  });

  it("reads its hint with the control, and its error in place of the hint", async () => {
    const field = setup({ hint: "至少 12 个字符" });
    expect(field.get("input").attributes("aria-describedby")).toBe(
      field.get("p").attributes("id"),
    );
    expect(field.get("p").text()).toBe("至少 12 个字符");
    await field.setProps({ error: "密码太短" });
    expect(field.text()).not.toContain("至少 12 个字符");
    expect(field.get("p").text()).toBe("密码太短");
    expect(field.get("input").attributes("aria-describedby")).toBe(
      field.get("p").attributes("id"),
    );
    expect(field.get("input").attributes("aria-invalid")).toBe("true");
  });
});

describe("an input", () => {
  it("takes text and passes it on", async () => {
    const value = ref("");
    const wrapper = mount({
      render: () =>
        h(AppInput, {
          name: "username",
          modelValue: value.value,
          "onUpdate:modelValue": (next: string | number) =>
            void (value.value = String(next)),
        }),
    });
    await wrapper.get("input").setValue("admin");
    expect(value.value).toBe("admin");
    expect(wrapper.get("input").attributes("name")).toBe("username");
    expect(wrapper.get("input").attributes("type")).toBe("text");
  });

  it("can be told apart as a password field", () => {
    const wrapper = mount(AppInput, {
      props: { type: "password", autocomplete: "current-password" },
    });
    expect(wrapper.get("input").attributes("type")).toBe("password");
    expect(wrapper.get("input").attributes("autocomplete")).toBe(
      "current-password",
    );
  });
});

describe("a select", () => {
  it("is named, and reports what was chosen", async () => {
    const wrapper = mount(AppSelect, {
      props: { label: "语言", modelValue: "en" },
      slots: {
        default: [
          h("option", { value: "zh-Hans" }, "简体中文"),
          h("option", { value: "en" }, "English"),
        ],
      },
    });
    expect(wrapper.get("select").attributes("aria-label")).toBe("语言");
    expect(wrapper.findAll("option").map((option) => option.text())).toEqual([
      "简体中文",
      "English",
    ]);
    await wrapper.get("select").setValue("zh-Hans");
    expect(wrapper.emitted("update:modelValue")).toEqual([["zh-Hans"]]);
  });
});

describe("a checkbox", () => {
  it("is named by its label, and toggles from the label", async () => {
    const value = ref(false);
    const wrapper = mount({
      render: () =>
        h(
          AppCheckbox,
          {
            name: "remember",
            modelValue: value.value,
            "onUpdate:modelValue": (next: boolean) => void (value.value = next),
          },
          { default: () => "保持登录 30 天" },
        ),
    });
    expect(wrapper.get("label").text()).toBe("保持登录 30 天");
    expect(wrapper.get("input").attributes("name")).toBe("remember");
    await wrapper.get("input").setValue(true);
    expect(value.value).toBe(true);
    expect(wrapper.get("label").text()).toBe("保持登录 30 天");
  });
});

describe("an alert", () => {
  it("announces an error and only shows a notice", () => {
    const error = mount(AppAlert, {
      props: { tone: "error" },
      slots: { default: "密码太短" },
    });
    expect(error.get('[role="alert"]').text()).toBe("密码太短");
    const notice = mount(AppAlert, { slots: { default: "请重新登录" } });
    expect(notice.find('[role="alert"]').exists()).toBe(false);
    expect(notice.text()).toBe("请重新登录");
  });
});

describe("a card", () => {
  it("is titled, or has no header at all", () => {
    const titled = mount(AppCard, {
      props: { title: "服务" },
      slots: { default: "内容", actions: () => h("button", {}, "新建") },
    });
    expect(titled.get("h2").text()).toBe("服务");
    expect(titled.get("button").text()).toBe("新建");
    expect(titled.text()).toContain("内容");
    const plain = mount(AppCard, { slots: { default: "只有内容" } });
    expect(plain.find("header").exists()).toBe(false);
    expect(plain.text()).toBe("只有内容");
  });
});

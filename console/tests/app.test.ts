import { mount } from "@vue/test-utils";
import { describe, expect, it } from "vitest";
import App from "../src/App.vue";

describe("the console while it is being built", () => {
  it("says so and points at the current console", () => {
    const page = mount(App);
    expect(page.get("h1").text()).toBe("新控制台正在建设中");
    expect(page.get("a").attributes("href")).toBe("/legacy/");
  });
});

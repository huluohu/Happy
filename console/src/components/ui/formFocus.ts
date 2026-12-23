import { nextTick } from "vue";

/** Moves keyboard focus to the first field a form marked invalid. */
export async function focusFirstInvalid(
  form: HTMLElement | null,
): Promise<void> {
  await nextTick();
  form?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
}

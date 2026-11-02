import type { AuditPage, AuditQuery } from "./api";
export interface AuditRequest<Q = AuditQuery> {
  id: number;
  query: Q;
  history: string[];
}
export class AuditPager<
  Q extends { cursor?: string } = AuditQuery,
  P extends { cursor: string; nextCursor?: string } = AuditPage,
> {
  page: P | null = null;
  active: Q | null = null;
  history: string[] = [];
  loading = false;
  error = "";
  private generation = 0;
  begin(query: Q, history: string[] = []): AuditRequest<Q> {
    this.loading = true;
    this.error = "";
    return {
      id: ++this.generation,
      query: { ...query },
      history: [...history],
    };
  }
  accept(request: AuditRequest<Q>, page: P): boolean {
    if (request.id !== this.generation) return false;
    this.active = { ...request.query, cursor: page.cursor };
    this.history = [...request.history];
    this.page = page;
    this.loading = false;
    this.error = "";
    return true;
  }
  reject(request: AuditRequest<Q>, code: string): boolean {
    if (request.id === this.generation) {
      this.loading = false;
      this.error = code;
      return true;
    }
    return false;
  }
  next(): AuditRequest<Q> {
    if (!this.active || !this.page?.nextCursor)
      throw new Error("audit_no_next");
    return this.begin({ ...this.active, cursor: this.page.nextCursor }, [
      ...this.history,
      this.active.cursor ?? "",
    ]);
  }
  previous(): AuditRequest<Q> {
    if (!this.active || !this.history.length)
      throw new Error("audit_no_previous");
    return this.begin(
      { ...this.active, cursor: this.history[this.history.length - 1] },
      this.history.slice(0, -1),
    );
  }
  reset(): void {
    this.invalidate();
    this.page = null;
    this.active = null;
    this.history = [];
    this.error = "";
  }
  invalidate(): void {
    this.generation++;
    this.loading = false;
  }
}

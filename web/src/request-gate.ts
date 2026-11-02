// Read requests are valid only for the current input and mounted session.
export class ReadEpoch {
  private generation = 0;
  begin() {
    return ++this.generation;
  }
  invalidate() {
    this.generation++;
  }
  accepts(generation: number) {
    return generation === this.generation;
  }
}

export interface PreviewRequest {
  identityVersion: number;
  generation: number;
  version: number;
}
export class PreviewGate {
  private epoch = new ReadEpoch();
  begin(version: number, identityVersion = 0): PreviewRequest {
    return { generation: this.epoch.begin(), version, identityVersion };
  }
  invalidate() {
    this.epoch.invalidate();
  }
  accepts(
    request: PreviewRequest,
    currentVersion: number,
    identityVersion = 0,
  ) {
    return (
      request.version === currentVersion &&
      request.identityVersion === identityVersion &&
      this.epoch.accepts(request.generation)
    );
  }
}

// Shared owner for local download URLs. Content is not retained by this owner.
export class BlobArtifact {
  url = "";
  private owner: Pick<typeof URL, "createObjectURL" | "revokeObjectURL">;
  constructor(
    owner: Pick<typeof URL, "createObjectURL" | "revokeObjectURL"> = URL,
  ) {
    this.owner = owner;
  }
  clear() {
    if (this.url) this.owner.revokeObjectURL(this.url);
    this.url = "";
  }
  replace(blob: Blob) {
    this.clear();
    this.url = this.owner.createObjectURL(blob);
  }
}

export const assets = {
  logos: {
    qilin: "/brand/logos/qilin-primary.svg",
    baize: "/brand/logos/baize-primary.svg",
    qilinReverse: "/brand/logos/qilin-reverse.svg",
    baizeReverse: "/brand/logos/baize-reverse.svg",
  },
  wordmarks: {
    qilin: "/brand/logos/qilin-wordmark-bilingual-primary.svg",
    baize: "/brand/logos/baize-wordmark-bilingual-primary.svg",
    qilinReverse: "/brand/logos/qilin-wordmark-bilingual-reverse.svg",
    baizeReverse: "/brand/logos/baize-wordmark-bilingual-reverse.svg",
  },
  icons: {
    qilin: "/brand/logos/qilin-16.svg",
    baize: "/brand/logos/baize-16.svg",
  },
  motifs: {
    molin: "/brand/motifs/molin.svg",
    jize: "/brand/motifs/jize.svg",
    cangqiu: "/brand/motifs/cangqiu.svg",
    yaolu: "/brand/motifs/yaolu.svg",
  },
  orbs: Object.fromEntries(
    [
      "normal",
      "alert",
      "confirm",
      "running",
      "failed",
      "closed",
      "restore",
      "offline",
      "success",
    ].map((v) => [v, `/brand/orbs/orb-${v}.svg`]),
  ) as Record<
    | "normal"
    | "alert"
    | "confirm"
    | "running"
    | "failed"
    | "closed"
    | "restore"
    | "offline"
    | "success",
    string
  >,
};

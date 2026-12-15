import { describe, expect, it } from "vitest";
import { CAPTIONS, SHOT_MS } from "../src/explainer.js";

describe("explainer timeline", () => {
  it("runs five shots of six seconds (30 seconds total)", () => {
    expect(CAPTIONS).toHaveLength(5);
    expect(SHOT_MS).toBe(6000);
    expect(CAPTIONS.length * SHOT_MS).toBe(30000);
  });

  it("numbers every caption 1/5 to 5/5", () => {
    CAPTIONS.forEach((caption, i) => {
      expect(caption.startsWith(`${i + 1}/5`)).toBe(true);
    });
  });
});

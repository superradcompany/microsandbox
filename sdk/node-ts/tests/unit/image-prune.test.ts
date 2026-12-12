import { beforeEach, expect, it, vi } from "vitest";
import { UnsupportedOperationError } from "../../dist/errors.js";

const native = vi.hoisted(() => ({
  imagePrune: vi.fn(),
  supportsDanglingOnlyImagePrune: undefined as (() => boolean) | undefined,
}));
vi.mock("../../dist/internal/napi.js", () => ({ napi: native }));
import { Image } from "../../dist/image.js";

beforeEach(() => {
  vi.resetAllMocks();
  native.supportsDanglingOnlyImagePrune = undefined;
});

it("preserves busy-entry counts and accepts reports from older native libraries", async () => {
  const report = {
    imageRefsRemoved: 1, manifestsRemoved: 1, layersRemoved: 0,
    fsmetaRemoved: 1, vmdkRemoved: 1, bytesReclaimed: undefined,
  };
  native.imagePrune.mockResolvedValue({ ...report, skippedInUse: 3 });
  expect(await Image.prune()).toMatchObject({ skippedInUse: 3, bytesReclaimed: null });
  native.imagePrune.mockResolvedValue(report);
  expect((await Image.prune()).skippedInUse).toBe(0);
});

it("forwards danglingOnly and leaves the default call unchanged", async () => {
  native.supportsDanglingOnlyImagePrune = vi.fn(() => true);
  native.imagePrune.mockResolvedValue({
    imageRefsRemoved: 0, manifestsRemoved: 1, layersRemoved: 1,
    fsmetaRemoved: 1, vmdkRemoved: 1, bytesReclaimed: 10,
  });
  await Image.prune({ danglingOnly: true });
  expect(native.imagePrune).toHaveBeenCalledWith(true);
  await Image.prune();
  expect(native.imagePrune).toHaveBeenLastCalledWith(undefined);
});

it("refuses danglingOnly when the native package predates the capability", async () => {
  await expect(Image.prune({ danglingOnly: true })).rejects.toBeInstanceOf(
    UnsupportedOperationError,
  );
  expect(native.imagePrune).not.toHaveBeenCalled();
});

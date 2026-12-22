import { sep } from "node:path";
import { beforeEach, expect, it, vi } from "vitest";
import { UnsupportedOperationError } from "../../dist/errors.js";

const native = vi.hoisted(() => ({
  imagePrune: vi.fn(),
  supportsDanglingOnlyImagePrune: undefined as (() => boolean) | undefined,
  supportsCacheDirImagePrune: undefined as (() => boolean) | undefined,
}));
vi.mock("../../dist/internal/napi.js", () => ({ napi: native }));
import { Image } from "../../dist/image.js";

beforeEach(() => {
  vi.resetAllMocks();
  native.supportsDanglingOnlyImagePrune = undefined;
  native.supportsCacheDirImagePrune = undefined;
});

it("preserves busy-entry counts and accepts reports from older native libraries", async () => {
  const report = {
    imageRefsRemoved: 1, manifestsRemoved: 1, layersRemoved: 0,
    fsmetaRemoved: 1, vmdkRemoved: 1, bytesReclaimed: undefined,
  };
  native.imagePrune.mockResolvedValue({
    ...report,
    skippedInUse: 3,
    flatRefsRemoved: 2,
    flatBlobsRemoved: 1,
  });
  expect(await Image.prune()).toMatchObject({
    skippedInUse: 3,
    flatRefsRemoved: 2,
    flatBlobsRemoved: 1,
    bytesReclaimed: null,
  });
  native.imagePrune.mockResolvedValue(report);
  expect(await Image.prune()).toMatchObject({
    skippedInUse: 0,
    flatRefsRemoved: 0,
    flatBlobsRemoved: 0,
  });
  await Image.prune({ danglingOnly: false });
  expect(native.imagePrune).toHaveBeenLastCalledWith(false);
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

it("forwards cacheDir and refuses it when the native package predates the capability", async () => {
  await expect(Image.prune({ cacheDir: "/tmp/org-cache" })).rejects.toBeInstanceOf(
    UnsupportedOperationError,
  );
  expect(native.imagePrune).not.toHaveBeenCalled();

  native.supportsCacheDirImagePrune = vi.fn(() => true);
  native.imagePrune.mockResolvedValue({
    imageRefsRemoved: 0, manifestsRemoved: 1, layersRemoved: 1,
    fsmetaRemoved: 1, vmdkRemoved: 1, flatRefsRemoved: 1, flatBlobsRemoved: 1,
    bytesReclaimed: 10,
  });
  const absPath =
    process.platform === "win32" ? "C:\\tmp\\link\\..\\org-cache" : "/tmp/link/../org-cache";
  await Image.prune({ cacheDir: absPath });
  expect(native.imagePrune).toHaveBeenLastCalledWith(undefined, absPath);

  const relPath = `link${sep}..${sep}org-cache`;
  const cwd = process.cwd();
  const expectedRel = cwd.endsWith(sep) ? `${cwd}${relPath}` : `${cwd}${sep}${relPath}`;
  await Image.prune({ cacheDir: relPath });
  expect(native.imagePrune).toHaveBeenLastCalledWith(undefined, expectedRel);
});

it.each([
  [{ dangling_only: true }, "Unknown Image.prune option: dangling_only"],
  [{ danglingOnly: false, dangling_only: true }, "Unknown Image.prune option: dangling_only"],
  [{ danglingOnly: "true" }, "danglingOnly must be a boolean"],
  [{ cacheDir: "" }, "cacheDir must be a non-empty string"],
  [{ cacheDir: 123 }, "cacheDir must be a non-empty string"],
  [null, "Image.prune options must be a plain object"],
  [[], "Image.prune options must be a plain object"],
  [new Map([["danglingOnly", true]]), "Image.prune options must be a plain object"],
  [Object.create({ dangling_only: true }), "Image.prune options must be a plain object"],
])("rejects invalid prune options %j before native dispatch", async (options, message) => {
  const probe = vi.fn(() => true);
  native.supportsDanglingOnlyImagePrune = probe;

  const prune = Image.prune(options as Parameters<typeof Image.prune>[0]);
  await expect(prune).rejects.toThrow(new TypeError(message));
  expect(probe).not.toHaveBeenCalled();
  expect(native.imagePrune).not.toHaveBeenCalled();
});

/** Runtime-agnostic Web Streams transport for AF_VSOCK bridges (e.g. unkernel VsockConnection). */
export {
  WebStreamTransport as VsockTransport,
  type WebStreamLike as VsockStreamLike,
} from "@microsandbox/protocol-client";

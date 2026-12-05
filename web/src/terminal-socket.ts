import {
  decodeTerminalTicket,
  terminalInputFrame,
  terminalResizeFrame,
  terminalTicketFrame,
  type TerminalTicket,
} from "./terminal-model.ts";
export interface TerminalRenderer {
  write(bytes: Uint8Array, done: () => void): void;
  dispose(): void;
}
export interface TerminalSocketLike {
  binaryType: BinaryType;
  readyState: number;
  bufferedAmount: number;
  onopen: ((event: Event) => void) | null;
  onmessage: ((event: MessageEvent) => void) | null;
  onclose: ((event: CloseEvent) => void) | null;
  onerror: ((event: Event) => void) | null;
  send(data: Uint8Array): void;
  close(): void;
}
export type TerminalSocketFactory = (
  url: string,
  protocol: string,
) => TerminalSocketLike;
// No reconnect, URL ticket, transcript persistence or automatic clipboard actions.
export class TerminalConnection {
  private socket: TerminalSocketLike | null = null;
  private active = true;
  private queued = 0;
  private chunks = new Set<Uint8Array>();
  private total = 0;
  private ticket: string;
  private timer: ReturnType<typeof setTimeout>;
  private renderer: TerminalRenderer;
  private current: () => boolean;
  private ended: () => void;
  constructor(
    origin: string,
    ticket: TerminalTicket,
    renderer: TerminalRenderer,
    current: () => boolean,
    ended: () => void,
    factory: TerminalSocketFactory = (url, protocol) =>
      new WebSocket(url, protocol),
    ready: () => void = () => {},
  ) {
    this.renderer = renderer;
    this.current = current;
    this.ended = ended;
    decodeTerminalTicket(ticket);
    const u = new URL(origin);
    if (
      u.protocol !== "https:" ||
      u.origin !== origin ||
      ticket.expires === "" ||
      Date.parse(ticket.expires) <= Date.now() ||
      !current()
    )
      throw new Error("terminal_connection_unavailable");
    terminalTicketFrame(ticket.token);
    this.ticket = ticket.token;
    this.timer = setTimeout(() => this.close(), 3000);
    try {
      const socket = factory(
        `wss://${u.host}/api/terminal/connect`,
        "happy-terminal.v1",
      );
      this.socket = socket;
      socket.binaryType = "arraybuffer";
      socket.onopen = () => {
        if (!this.live()) {
          this.close();
          return;
        }
        clearTimeout(this.timer);
        try {
          socket.send(terminalTicketFrame(this.ticket));
          this.ticket = "";
          ready();
        } catch {
          this.close();
        }
      };
      socket.onmessage = (event) => {
        if (!this.live()) {
          this.close();
          return;
        }
        if (
          !(event.data instanceof ArrayBuffer) ||
          event.data.byteLength < 2 ||
          event.data.byteLength > 4097
        ) {
          this.close();
          return;
        }
        const bytes = new Uint8Array(event.data);
        if (bytes[0] !== 0) {
          this.close();
          return;
        }
        const output = bytes.slice(1);
        bytes.fill(0);
        this.total += output.length;
        this.queued += output.length;
        if (this.total > 8 << 20 || this.queued > 65536) {
          output.fill(0);
          this.close();
          return;
        }
        try {
          this.chunks.add(output);
          renderer.write(output, () => {
            this.chunks.delete(output);
            this.queued -= output.length;
            output.fill(0);
          });
        } catch {
          output.fill(0);
          this.close();
        }
      };
      socket.onclose = () => this.close();
      socket.onerror = () => this.close();
    } catch {
      this.close();
      throw new Error("terminal_connection_unavailable");
    }
  }
  private live() {
    return this.active && this.current();
  }
  private send(frame: Uint8Array) {
    if (
      !this.live() ||
      this.socket?.readyState !== 1 ||
      this.socket.bufferedAmount > 65536
    ) {
      frame.fill(0);
      this.close();
      return false;
    }
    try {
      this.socket.send(frame);
      frame.fill(0);
      return true;
    } catch {
      frame.fill(0);
      this.close();
      return false;
    }
  }
  input(value: string) {
    try {
      return this.send(terminalInputFrame(value));
    } catch {
      return false;
    }
  }
  resize(rows: number, cols: number) {
    try {
      return this.send(terminalResizeFrame(rows, cols));
    } catch {
      return false;
    }
  }
  close() {
    if (!this.active) return;
    this.active = false;
    clearTimeout(this.timer);
    this.ticket = "";
    const socket = this.socket;
    this.socket = null;
    if (socket) {
      socket.onopen = null;
      socket.onmessage = null;
      socket.onclose = null;
      socket.onerror = null;
      socket.close();
    }
    for (const chunk of this.chunks) chunk.fill(0);
    this.chunks.clear();
    this.renderer.dispose();
    this.ended();
  }
}

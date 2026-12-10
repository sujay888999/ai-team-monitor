/**
 * WebSocket 连接管理器
 * 管理所有客户端连接，推送实时事件、任务更新、告警
 */
import type { WebSocket } from 'ws';

type MessageHandler = (data: unknown, ws: WebSocket) => void;

interface ClientInfo {
  ws: WebSocket;
  identityKey: string | null;
  connectedAt: Date;
}

class WebSocketManager {
  private clients = new Map<WebSocket, ClientInfo>();
  private messageHandlers = new Map<string, MessageHandler>();

  addClient(ws: WebSocket, identityKey: string | null = null): void {
    this.clients.set(ws, { ws, identityKey, connectedAt: new Date() });
    ws.on('close', () => {
      this.clients.delete(ws);
    });
    ws.on('error', () => {
      this.clients.delete(ws);
    });
    console.log(`[WS] 客户端连接，当前连接数: ${this.clients.size}`);
  }

  removeClient(ws: WebSocket): void {
    this.clients.delete(ws);
  }

  setIdentity(ws: WebSocket, identityKey: string): void {
    const info = this.clients.get(ws);
    if (info) {
      info.identityKey = identityKey;
    }
  }

  get clientCount(): number {
    return this.clients.size;
  }

  /** 广播消息到所有连接 */
  broadcast(type: string, data: unknown): void {
    const msg = JSON.stringify({ type, data, timestamp: new Date().toISOString() });
    for (const [ws] of this.clients) {
      try {
        if (ws.readyState === ws.OPEN) {
          ws.send(msg);
        }
      } catch {
        // 忽略发送失败
      }
    }
  }

  /** 发送消息给特定连接 */
  sendTo(ws: WebSocket, type: string, data: unknown): void {
    const msg = JSON.stringify({ type, data, timestamp: new Date().toISOString() });
    try {
      if (ws.readyState === ws.OPEN) {
        ws.send(msg);
      }
    } catch {
      // 忽略
    }
  }

  /** 注册消息处理器（预留扩展点） */
  registerHandler(type: string, handler: MessageHandler): void {
    this.messageHandlers.set(type, handler);
  }
}

export const wsManager = new WebSocketManager();

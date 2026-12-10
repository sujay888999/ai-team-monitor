/**
 * WebSocket Hook — 自动重连 + 首帧鉴权
 *
 * 第六轮改进（P0-1 WebSocket Token 日志泄漏修复）：
 *   - 不再在 URL 查询参数中传递 JWT，避免 Token 进入访问日志
 *   - 连接建立后，客户端立即发送 {type:'auth', token} 认证消息
 *   - 服务端验证 Admin JWT 后才允许订阅管理事件
 *   - 认证消息不写入日志
 */
import { useEffect, useRef, useState, useCallback } from 'react';
import { getToken } from '../api/client.js';

export interface WsMessage {
  type: string;
  data: unknown;
  timestamp: string;
}

export function useWebSocket(onMessage?: (msg: WsMessage) => void) {
  const [connected, setConnected] = useState(false);
  const [messages, setMessages] = useState<WsMessage[]>([]);
  const wsRef = useRef<WebSocket | null>(null);
  const reconnectAttempts = useRef(0);
  const onMessageRef = useRef(onMessage);
  const shouldReconnect = useRef(true);

  // 保持 onMessage 的最新引用
  useEffect(() => {
    onMessageRef.current = onMessage;
  }, [onMessage]);

  const connect = useCallback(() => {
    if (wsRef.current) return;

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    // 第六轮：不再在 URL 中附加 token，使用首帧鉴权
    const wsUrl = `${protocol}//${window.location.host}/ws`;
    const ws = new WebSocket(wsUrl);
    wsRef.current = ws;

    ws.onopen = () => {
      setConnected(true);
      reconnectAttempts.current = 0;
      console.log('[WS] 已连接，发送首帧认证消息');

      // 首帧鉴权：连接建立后立即发送认证消息
      const token = getToken();
      if (token) {
        ws.send(JSON.stringify({ type: 'auth', token }));
      } else {
        // 无 Token，服务端将关闭连接
        console.warn('[WS] 无认证令牌，等待服务端关闭连接');
      }
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data) as WsMessage;
        setMessages((prev) => [...prev.slice(-200), msg]);
        onMessageRef.current?.(msg);
      } catch {
        // 忽略
      }
    };

    ws.onclose = (event) => {
      setConnected(false);
      wsRef.current = null;
      console.log(`[WS] 连接已断开 (code=${event.code})`);
      if (shouldReconnect.current) {
        reconnectAttempts.current++;
        const delay = Math.min(1000 * reconnectAttempts.current, 10000);
        setTimeout(() => connect(), delay);
      }
    };

    ws.onerror = () => {
      console.error('[WS] 连接错误');
    };
  }, []);

  useEffect(() => {
    shouldReconnect.current = true;
    connect();

    return () => {
      shouldReconnect.current = false;
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [connect]);

  const sendMessage = useCallback((msg: unknown) => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify(msg));
    }
  }, []);

  return { connected, messages, sendMessage, reconnect: connect };
}

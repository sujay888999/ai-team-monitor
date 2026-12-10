import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import './styles/global.css';
import App from './App.js';
import Login from './pages/Login.js';
import Dashboard from './pages/Dashboard.js';
import TaskCenter from './pages/TaskCenter.js';
import AgentPanel from './pages/AgentPanel.js';
import EventTimeline from './pages/EventTimeline.js';
import Alerts from './pages/Alerts.js';
import AuditCenter from './pages/AuditCenter.js';
import Stats from './pages/Stats.js';
import Backup from './pages/Backup.js';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<App />}>
          <Route index element={<Dashboard />} />
          <Route path="login" element={<Login />} />
          <Route path="tasks" element={<TaskCenter />} />
          <Route path="agents" element={<AgentPanel />} />
          <Route path="events" element={<EventTimeline />} />
          <Route path="alerts" element={<Alerts />} />
          <Route path="audit" element={<AuditCenter />} />
          <Route path="stats" element={<Stats />} />
          <Route path="backup" element={<Backup />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  </React.StrictMode>,
);

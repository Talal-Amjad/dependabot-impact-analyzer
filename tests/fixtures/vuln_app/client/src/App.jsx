import { Routes, Route } from 'react-router-dom';
export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/dashboard" element={<RequireAuth><Dashboard /></RequireAuth>} />
      <Route path="/admin" element={<RequireAuth><AdminPanel /></RequireAuth>} />
      <Route path="/admin/users" element={<AdminUsers />} />
      <Route path="/billing" element={<Billing />} />
    </Routes>
  );
}

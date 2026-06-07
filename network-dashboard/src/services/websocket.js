export const connectDashboardSocket = ({ onMessage, onOpen, onClose, onError }) => {
  const controller = {
    close: () => {
      console.warn('WebSocket placeholder closed. Replace with a real backend connection.');
    },
  };

  if (typeof window === 'undefined') {
    return controller;
  }

  // Future integration:
  // const socket = new WebSocket(import.meta.env.VITE_DASHBOARD_WS_URL || 'wss://your-backend.example.com');
  // socket.addEventListener('open', onOpen);
  // socket.addEventListener('close', onClose);
  // socket.addEventListener('error', onError);
  // socket.addEventListener('message', (event) => {
  //   const payload = JSON.parse(event.data);
  //   onMessage(payload);
  // });
  // return {
  //   close: () => socket.close(),
  // };

  return controller;
};

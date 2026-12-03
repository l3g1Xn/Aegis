export type DeviceApp = {
  id: string;
  name: string;
  request: string;
};

export const DEVICE_APPS: DeviceApp[] = [
  { id: "browser", name: "Browser", request: "GET https://www.wikipedia.org/ HTTP/1.1" },
  { id: "mail", name: "Mail", request: "GET https://mail.example/inbox HTTP/1.1" },
  { id: "maps", name: "Maps", request: "GET https://tiles.example/detroit/16 HTTP/1.1" },
  { id: "messages", name: "Messages", request: "POST https://push.example/v1/send HTTP/1.1" },
  { id: "photos", name: "Photos", request: "PUT https://photos.example/upload HTTP/1.1" },
  { id: "store", name: "Store", request: "GET https://store.example/catalog HTTP/1.1" },
  { id: "music", name: "Music", request: "GET https://audio.example/stream HTTP/1.1" },
  { id: "resolver", name: "Resolver", request: "DNS query A aegis.local" },
];

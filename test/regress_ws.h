#ifndef REGRESS_WS_H
#define REGRESS_WS_H

void http_on_ws_cb(struct evhttp_request *req, void *arg);
void http_ws_test(void *arg);
void http_ws_msg_limit_test(void *arg);
void http_ws_early_free_test(void *arg);
void http_ws_fragmentation_test(void *arg);
void http_ws_invalid_frames_test(void *arg);
void http_ws_cb_free_test(void *arg);

#endif /* REGRESS_WS_H */

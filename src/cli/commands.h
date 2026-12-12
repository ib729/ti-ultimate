#ifndef TIU_CLI_COMMANDS_H
#define TIU_CLI_COMMANDS_H

/* Every command entry point. main.c dispatches to these; tests can call them
   directly with the argv shape main.c produces: argv[0] is the first real
   argument, not the program name.
 *
 * A verb that is not listed here is either unimplemented or not a verb. */
int tiu_cmd_tns_list(int argc, char **argv);
int tiu_cmd_tns_info(int argc, char **argv);
int tiu_cmd_tns_verify(int argc, char **argv);
int tiu_cmd_tns_get(int argc, char **argv);
int tiu_cmd_tns_extract(int argc, char **argv);
int tiu_cmd_tns_create(int argc, char **argv);
int tiu_cmd_tns_append(int argc, char **argv);
int tiu_cmd_tns_delete(int argc, char **argv);
int tiu_cmd_tns_repack(int argc, char **argv);
int tiu_cmd_tns_new(int argc, char **argv);

int tiu_cmd_dev_list(int argc, char **argv);
int tiu_cmd_dev_info(int argc, char **argv);
int tiu_cmd_dev_ls(int argc, char **argv);
int tiu_cmd_dev_get(int argc, char **argv);
int tiu_cmd_dev_put(int argc, char **argv);
int tiu_cmd_dev_rm(int argc, char **argv);
int tiu_cmd_dev_mv(int argc, char **argv);
int tiu_cmd_dev_mkdir(int argc, char **argv);
int tiu_cmd_dev_df(int argc, char **argv);
int tiu_cmd_dev_ping(int argc, char **argv);
int tiu_cmd_dev_shot(int argc, char **argv);
int tiu_cmd_doc_show(int argc, char **argv);
int tiu_cmd_doc_settings(int argc, char **argv);
int tiu_cmd_doc_pages(int argc, char **argv);
int tiu_cmd_doc_new(int argc, char **argv);

int tiu_cmd_doc_decode(int argc, char **argv);
int tiu_cmd_doc_encode(int argc, char **argv);
int tiu_cmd_img_list(int argc, char **argv);
int tiu_cmd_img_info(int argc, char **argv);
int tiu_cmd_img_extract(int argc, char **argv);
int tiu_cmd_flash_info(int argc, char **argv);
int tiu_cmd_flash_create(int argc, char **argv);
int tiu_cmd_img_add(int argc, char **argv);
int tiu_cmd_img_rm(int argc, char **argv);
int tiu_cmd_img_convert(int argc, char **argv);
int tiu_cmd_dev_key(int argc, char **argv);
int tiu_cmd_dev_sendos(int argc, char **argv);

int tiu_cmd_ndless_info(int argc, char **argv);
int tiu_cmd_ndless_extract(int argc, char **argv);
int tiu_cmd_ndless_create(int argc, char **argv);

#endif

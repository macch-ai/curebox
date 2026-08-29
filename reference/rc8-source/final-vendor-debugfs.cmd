rm /etc/init/hw/init.bigfish.rc
write work/dinax_forensics/patch_payload/final/vendor-init.bigfish.rc /etc/init/hw/init.bigfish.rc
set_inode_field /etc/init/hw/init.bigfish.rc mode 0100644
set_inode_field /etc/init/hw/init.bigfish.rc uid 0
set_inode_field /etc/init/hw/init.bigfish.rc gid 0
ea_set -f work/dinax_forensics/patch_payload/vendor_configs_file.selinux /etc/init/hw/init.bigfish.rc security.selinux
rm /etc/dinax-maintenance.sh
write work/dinax_forensics/patch_payload/final/dinax-maintenance.sh /etc/dinax-maintenance.sh
set_inode_field /etc/dinax-maintenance.sh mode 0100644
set_inode_field /etc/dinax-maintenance.sh uid 0
set_inode_field /etc/dinax-maintenance.sh gid 0
ea_set -f work/dinax_forensics/patch_payload/vendor_configs_file.selinux /etc/dinax-maintenance.sh security.selinux

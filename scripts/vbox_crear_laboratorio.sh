#!/usr/bin/env bash
# Crea las tres VMs del laboratorio en VirtualBox (anfitrión Linux/macOS; en Windows use los mismos
# comandos con VBoxManage.exe). Requiere un ISO de Debian o Ubuntu Server.
# Uso: ./vbox_crear_laboratorio.sh /ruta/al/instalador.iso
set -euo pipefail
ISO="${1:?Indique la ruta del ISO}"
NET="dhcpnet"                       # nombre de la Internal Network (aislada del anfitrión)
declare -A MAC=( [dhcp-vm1]=080027AA0001 [dhcp-vm2]=080027BB0002 [dhcp-vm3]=080027CC0003 )

for vm in dhcp-vm1 dhcp-vm2 dhcp-vm3; do
  VBoxManage createvm --name "$vm" --ostype Debian_64 --register
  VBoxManage modifyvm "$vm" --memory 1024 --cpus 1 --vram 16 \
      --nic1 intnet --intnet1 "$NET" --macaddress1 "${MAC[$vm]}" --nictype1 82540EM \
      --nic2 nat                    # TEMPORAL: solo para instalar paquetes; se retira antes de las pruebas
  VBoxManage createmedium disk --filename "$HOME/VirtualBox VMs/$vm/$vm.vdi" --size 8192
  VBoxManage storagectl "$vm" --name SATA --add sata
  VBoxManage storageattach "$vm" --storagectl SATA --port 0 --device 0 --type hdd --medium "$HOME/VirtualBox VMs/$vm/$vm.vdi"
  VBoxManage storageattach "$vm" --storagectl SATA --port 1 --device 0 --type dvddrive --medium "$ISO"
done

# La VM2 captura todo el tráfico del segmento: modo promiscuo permitido en la red interna.
VBoxManage modifyvm dhcp-vm2 --nicpromisc1 allow-all
echo "Listo. Instale el sistema en cada VM (sin entorno gráfico). Luego aplique el paso 'retirar NAT' de la guía."

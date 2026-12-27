# SerenLink for SignalK

Records your boat's data on board and uploads it to SerenLink. What the connection cannot take
waits on disk, through outages and restarts, and what could not be kept is reported as missing.

## Setting up

1. Install the plugin, and turn it on under *Server → Plugin Config → SerenLink*. It records from
   now on.
2. The plugin's status shows its public key. Register the boat with it, and you get a device id.
3. Enter the server and the device id in the plugin's settings.

The status says "Up to date" once everything has arrived. The newest values can take a minute to be
sent. If it says that the plugin stopped, turn it off and on again.

## Good to know

- **The plugin's key is a file** in SignalK's configuration folder
  (`plugin-config-data/<package>/vfs/data`). Whoever can read that folder can send data in your
  boat's name, and the plugin cannot close it to the other users of the computer: do that yourself
  if there are any. Do not share a backup of it, and do not run two servers from copies of it.
- Recorded data takes up to 1 GiB there. The limit is in the settings. When it is reached, the
  least important and oldest data goes first.
- Numbers and switches are recorded, also those SerenLink does not know. Text it does not know is
  not. Other vessels (AIS) are not recorded.
- If two instruments give the same value, only one is followed. Set SignalK's source priorities to
  choose which.

# Cracking the Acme-WiFi capture — command log

This is just the raw sequence of commands I ran to go from the pcap to the flag. 

## 1. Pull the handshakes out of the capture

```bash
hcxpcapngtool -o handshakes.22000 capture-5__3_.pcap
```

This reads the raw 802.11 capture and spits out every EAPOL handshake it can find, in the format hashcat wants (mode 22000). It tells you how many handshake pairs it wrote.

## 2. Run the mask attack

```bash
hashcat -m 22000 -a 3 handshakes.22000 'Acme?d?d?d?d?d?d'
```

`-m 22000` tells hashcat these are WPA handshakes, `-a 3` means mask attack (as opposed to a wordlist). The mask itself is `Acme` followed by six `?d` placeholders — each `?d` is one digit, 0 through 9. So it's brute-forcing exactly the space the IT policy describes: `Acme123456`-style passwords.

## 3. Check what got cracked

```bash
hashcat -m 22000 handshakes.22000 --show
```

This prints whatever hashcat already recovered from the run above, without redoing the attack. Useful because the previous command's output scrolls by fast and it's easy to miss which hash matched which password.

If more than one hash comes back cracked for the same network, don't just grab the first line — check that the handshakes actually completed (all four EAPOL messages, not just the first two) before trusting the password that came out of them.

## 4. Decrypt in Wireshark

In Wireshark go to

```
Edit → Preferences → Protocols → IEEE 802.11 → Decryption keys → Edit...
```

and add a key of type `wpa-pwd` with the value

```
<password>:<SSID>
```

(in this case the recovered password and `Acme-WiFi`). Tick "Enable decryption" on the same preferences page. Once that's in, the protected frames for that network stop being gibberish and you can read the HTTP traffic underneath — which is where the flag was sitting, inside a POST request.

## 5. Confirm the key actually worked

Type this in the display filter bar:

```
wlan.bssid==00:1a:1e:06:6a:7c && wlan.fc.protected==1
```

Click on one of the resulting frames and look at the packet details pane. If the key you entered is right, you'll see a decrypted layer underneath the 802.11 header — IP, TCP, maybe HTTP — instead of just raw encrypted bytes. If it's still showing gibberish / only the 802.11 layer with no IP underneath, the password or the SSID you typed in step 4 is wrong.

## 6. Find the flag

Change the filter to:

```
http.request
```

This lists every HTTP request once the traffic is decrypted. The one that matters is a `POST` to `/api/notes`. Right-click that frame and pick **Follow → HTTP Stream** — this reassembles the whole request/response and shows the body as plain text, which is where the flag shows up.

That's the whole thing, command-line and Wireshark together.

![img1.png](img1.png)
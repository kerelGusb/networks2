## Запуск чата

```sh
./chat keygen alice-private.pem alice-public.pem
./chat keygen bob-private.pem bob-public.pem
```

1 терминал:
```sh
./chat server 9000 bob bob-private.pem bob-public.pem known_bob
```

2 терминал:
```sh
./chat client 127.0.0.1 9000 alice alice-private.pem alice-public.pem known_alice
```


## Работа с MitM

```sh
./chat keygen alice-private.pem alice-public.pem
./chat keygen bob-private.pem bob-public.pem
./chat keygen mitm-private.pem mitm-public.pem
```

1 терминал:
```sh
./chat server 9000 bob bob-private.pem bob-public.pem known_bob
```

2 терминал:
```sh
./mitm 1 9001 127.0.0.1 9000
```
или
```sh
./mitm 2 9001 127.0.0.1 9000 mitm-private.pem mitm-public.pem
```

3 терминал:
```sh
./chat client 127.0.0.1 9001 alice alice-private.pem alice-public.pem known_alice
```
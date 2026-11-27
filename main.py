from datetime import datetime, timedelta
from collections import Counter

def carregar_logs(caminho_arquivo="log_acessos_teste"):
        registros = []
        erros = []

        try:
            with open(caminho_arquivo, 'r', encoding='utf-8') as arquivo:

                total_colunas = 4

                for num_linha, linha in enumerate(arquivo, start=1):
                    try:
                        #1. Se encontrar alguma linha em branco, ignora e continua
                        if not linha.strip():
                            continue

                        #2. Separando e limpando campos
                        campos = [x.strip() for x in linha.split("|")]

                        #3. Conta as colunas vazias
                        if len(campos) != total_colunas:
                            erros.append(f"Linha {num_linha}: erro nas colunas, vieram {len(campos)} de {total_colunas}")
                            continue

                        #4. captura das posições vazias
                        if not all(campos):
                            posicoes_vazias = [pos for pos, valor in enumerate(campos, start=1) if not valor]
                            erros.append(f"Aviso - Linha {num_linha}: dado faltando nas posições {posicoes_vazias}")
                            continue

                        #6. Guardar os dados da lista em váriaveis
                        data = datetime.strptime(campos[0], "%Y-%m-%d %H:%M:%S")
                        ip = campos[1]
                        usuario = campos[2]
                        status = campos[3]

                        #7. Guardar as váriaveis com nomes do campo
                        logs = {
                            "ID": num_linha,
                            "data": data,
                            "ip": ip,
                            "usuario": usuario,
                            "status": status
                        }

                        registros.append(logs)

                    #7. captura de erros
                    except ValueError:
                        erros.append(f"A data está errada, na linha: {num_linha}")
                        continue

        except FileNotFoundError:
            print("Esse arquivo não existe!")

        return registros, erros

def buscar_falhas(lista_log):
    pares_usuario_ip = set()
    ips_com_falha = []
    usuarios_com_falha = []

    for log in lista_log:
        usuario = log["usuario"]
        ips = log["ip"]
        status = log["status"]

        pares_usuario_ip.add((usuario, ips))

        if status == "FALHA":
            ips_com_falha.append(ips)
            usuarios_com_falha.append(usuario)

    usuarios_por_ip = Counter(ip for usuario, ip in pares_usuario_ip)
    falhas_por_ip = Counter(ips_com_falha)
    falhas_por_usuario = Counter(usuarios_com_falha)

    return usuarios_por_ip, falhas_por_ip, falhas_por_usuario

def alerta(lista_log, limite_falhas = 4, janela_minutos = 10):
    janela = timedelta(minutes=janela_minutos)

    falhas_por_ip = {}

    #1. Agrupa todas as datas de FALHA para cada IP
    for log in lista_log:
        if log["status"] == "FALHA":
            ip = log["ip"]
            data = log["data"]
            falhas_por_ip.setdefault(ip, []).append(data)

    alertas = {}

    # 2. Ordena as datas em ordem crescente
    for ip, datas in falhas_por_ip.items():
        datas_ordenadas = sorted(datas)

    #3. sliding window para percorrer a lista de datas e fazer a soma do tempo
        # Percorre as sequências consecutivas de falhas, avançando uma posição
        # a cada iteração. O índice inicial é calculado conforme o limite
        # de falhas estabelecido, permitindo verificar cada janela possível.
        for i in range(limite_falhas - 1, len(datas_ordenadas)):
            diferenca = datas_ordenadas[i] - datas_ordenadas[i - (limite_falhas - 1)]
            if diferenca <= janela:
                alertas[ip] = {
                    "inicio": datas_ordenadas[i - (limite_falhas - 1)],
                    "fim": datas_ordenadas[i],
                    "intervalo": diferenca,
                    "quantidade": limite_falhas
                }
                break # Já confirmou o alerta para este IP, pode ir para o próximo

    return alertas

def gerar_relatorio_completo(registros, erros, usuario_por_ip, falhas_por_ip, falhas_por_usuario, ips_suspeitos, arquivo_saida="relatorio_acessos.txt"):
    linhas = []

    linhas.append("\n" + "=" * 65)
    linhas.append("1. ALERTAS DE FORÇA BRUTA")
    linhas.append("=" * 65)

    if not ips_suspeitos:
        linhas.append("\n Nenhum comportamento suspeito detectado")
    else:
        for ip, reg in ips_suspeitos.items():
            data_inicio_fmt = reg["inicio"].strftime('%Y-%m-%d %H:%M:%S')
            data_fim_fmt = reg["fim"].strftime('%Y-%m-%d %H:%M:%S')

            linhas.append(f"\nIP: {ip} | Quantidade: {reg['quantidade']}")
            linhas.append(f"Data inicio: {data_inicio_fmt}")
            linhas.append(f"Data fim: {data_fim_fmt}")
            linhas.append(f"Intervalo de tempo: {reg['intervalo']}")

    linhas.append("\n" + "=" * 65)
    linhas.append("2. ESTATÍSTICAS DE ACESSO")
    linhas.append("=" * 65)

    linhas.append("\n Contas distintas acessadas por IP:")
    for ip, qtd in usuario_por_ip.most_common():
        linhas.append(f"  - {ip:<15} | {qtd} conta(s)")

    linhas.append("\n Falhas por IP:")
    if not falhas_por_ip:
        linhas.append("  Nenhuma falha registrada")
    else:
        for ip, qtd in falhas_por_ip.most_common():
            linhas.append(f"  - {ip:<15} | {qtd} falha(s)")

    linhas.append("\n Falhas por usuario:")
    if not falhas_por_usuario:
        linhas.append("  Nenhuma falha registrada")
    else:
        for usuario, qtd in falhas_por_usuario.most_common():
            linhas.append(f"  - {usuario:<15} | {qtd} falha(s)")

    linhas.append("\n" + "=" * 65)
    linhas.append("3. CARREGAMENTO DE LOGS")
    linhas.append("=" * 65)
    linhas.append(f"\n Resumo: {len(registros)} registro(s) válido(s) | {len(erros)} linhas ignorada(s)")

    if erros:
        linhas.append("\n Erros/Avisos encontrados durante a leitura:")
        for erro in erros:
            linhas.append(f"   - {erro}")

    if registros:
        linhas.append("\n Registros carregados:")
        linhas.append(f"   {'ID':<4} | {'DATA E HORA':<19} | {'IP':<15} | {'USUÁRIO':<12} | {'STATUS'}")
        linhas.append("  " + "-" * 40)
        for reg in registros:
            data_fmt = reg["data"].strftime("%Y-%m-%d %H:%M:%S")
            linhas.append(f"   {reg['ID']:<4} | {data_fmt:<19} | {reg['ip']:<15} | {reg['usuario']:<12} | {reg['status']}")

    # Junta todas as linhas com quebra de linha
    texto_final = "\n".join(linhas)

    # 1. Exibe no terminal
    print(texto_final)

    # 2. Salva no arquivo .txt
    with open(arquivo_saida, "w", encoding="utf-8") as arquivo:
        arquivo.write(texto_final)

    print(f"Relatório final salvo com sucesso em: {arquivo_saida}")

registros, erros = carregar_logs("log_acessos_teste")
qtd_ips_usuario, qtd_falhas_ip, qtd_falhas_usuario = buscar_falhas(registros)
ips_suspeitos = alerta(registros, 4, 10)

gerar_relatorio_completo(registros, erros, qtd_ips_usuario, qtd_falhas_ip, qtd_falhas_usuario, ips_suspeitos, arquivo_saida="relatorio_acessos.txt")



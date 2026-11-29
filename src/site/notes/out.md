---
{"dg-publish":true,"dg-home":true,"permalink":"/out/","tags":["gardenEntry"],"dgPassFrontmatter":true,"dg-note-properties":{}}
---








# dual-regev
$$
\begin{array}{l|l}
\begin{array}{l}
\color{blue}{\mathsf{KeyGen}(1^\lambda)}\\
\hline
A\gets\mathbb Z_q^{n\times m}\\
x\gets D_{\mathbb Z^m,\sigma}\\
u=Ax\bmod q\\
\boxed{pk=(A,u),\ sk=x}\\[4pt]
\color{blue}{\mathsf{Dec}(sk,ct)}\\
\hline
z=c_0-x^Tc\\
\boxed{\mu'=\mathsf{Round}(z)}
\end{array}
&
\begin{array}{l}
\color{blue}{\mathsf{Enc}(pk,\mu)}\\
\hline
s\gets\mathbb Z_q^n\\
e\gets\chi^m,\ e_0\gets\chi\\
c=A^Ts+e\\
c_0=u^Ts+e_0+\lfloor q/2\rfloor\mu\\
\boxed{ct=(c,c_0)}
\end{array}
\end{array}
$$

$$
\begin{array}{l|l}
\begin{array}{l}
\color{blue}{\mathsf{Correctness}}\\
\hline
z=c_0-x^Tc\\
=\underbrace{(u-Ax)^Ts}_{=0}
+e_0-x^Te+\lfloor q/2\rfloor\mu\\
=\lfloor q/2\rfloor\mu+
\underbrace{e_0-x^Te}_{\text{noise}}\\
|e_0-x^Te|<q/4
\end{array}
&
\begin{array}{l}
\color{blue}{\mathsf{Security}}\\
\hline
\text{IND-CPA}\\
\text{Decisional LWE}\\
\text{Standard Model}
\end{array}
\end{array}
$$



## Compare with ElGamal
$$
\begin{array}{l|l}
\color{blue}{\text{ElGamal}}&
\color{blue}{\text{Dual-Regev}}\\
\hline
\mathsf{KeyGen}&\mathsf{KeyGen}\\
x\gets\mathbb Z_p&
A\gets\mathbb Z_q^{n\times m}\\
u=g^x&
x\gets D_{\mathbb Z^m,\sigma}\\
pk=(g,u)&u=Ax\bmod q\\
sk=x&pk=(A,u),\ sk=x\\
\hline
\mathsf{Enc}&\mathsf{Enc}\\
s\gets\mathbb Z_p&s\gets\mathbb Z_q^n\\
&e\gets\chi^m,\ e_0\gets\chi\\
c=g^s&c=A^Ts+e\\
c_0=u^s\cdot\mu&
c_0=u^Ts+e_0+\lfloor q/2\rfloor\mu\\
ct=(c,c_0)&ct=(c,c_0)\\
\hline
\mathsf{Dec}&\mathsf{Dec}\\
\mu=c_0/c^x&
\mu=\mathsf{Round}(c_0-x^Tc)
\end{array}
$$

$$
\boxed{
\underbrace{(g^x)^s=(g^s)^x}_{\text{ElGamal}}
\quad\longleftrightarrow\quad
\underbrace{(Ax)^Ts=x^T(A^Ts)}_{\text{Dual-Regev}}
}
$$

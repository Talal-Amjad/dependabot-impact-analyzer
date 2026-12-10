const params = new URLSearchParams(location.search);
function afterLogin() { window.location = params.get("next"); }
localStorage.setItem("token", "abc");
el.innerHTML = userInput;
